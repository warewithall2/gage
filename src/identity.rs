//! Keys and signatures.
//!
//! The seed comes from /dev/urandom rather than a crate, which drops a
//! dependency and makes the one security-critical source of randomness
//! something a reader can check in four lines.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// One of your own past keypairs.
///
/// The secrets are KEPT by an ordinary rotation and dropped by a compromise
/// rotation, and the difference matters in both directions. Keeping them is
/// what lets you collect mail that was already sealed to the old key and is
/// sitting on a relay -- rotating would otherwise silently destroy anything
/// in flight, which is a good way to make people never rotate. Dropping them
/// is right when the key is stolen: the thief has that secret, so every
/// envelope sealed to it is already readable by them, and your copy only
/// extends the window in which you keep reading mail they can read too.
pub struct RetiredSelf {
    pub retired_at: String,
    pub sign_pub: String,
    pub box_pub: String,
    pub reason: String,
    signing: Option<SigningKey>,
    sealing: Option<crypto_box::SecretKey>,
}

impl RetiredSelf {
    /// Still able to prove possession of the old mailbox.
    pub fn can_collect(&self) -> bool {
        self.signing.is_some() && self.sealing.is_some()
    }

    pub fn sign_b64(&self, msg: &[u8]) -> Option<String> {
        self.signing
            .as_ref()
            .map(|k| B64.encode(k.sign(msg).to_bytes()))
    }
}

pub struct Identity {
    pub handle: String,
    signing: SigningKey,
    /// X25519 secret for sealed boxes. Separate from the signing key rather
    /// than derived from it: deriving one key from another needs a
    /// domain-separated KDF done exactly right, and there is no benefit here
    /// worth inventing crypto for.
    sealing: crypto_box::SecretKey,
    /// Newest first.
    retired: Vec<RetiredSelf>,
}

/// On-disk identity. The signing seed is preserved across an upgrade so that
/// adding encryption does not change who you are -- every bundle you signed
/// before stays verifiable.
#[derive(serde::Serialize, serde::Deserialize)]
struct StoredKeys {
    v: u32,
    sign_seed: String,
    box_secret: String,
    #[serde(default)]
    retired: Vec<StoredRetired>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StoredRetired {
    retired_at: String,
    sign_pub: String,
    box_pub: String,
    #[serde(default)]
    reason: String,
    /// Absent once the secrets have been dropped. The PUBLIC halves stay
    /// forever: they are what makes your own old signatures identifiable as
    /// yours rather than as some stranger's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sign_seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    box_secret: Option<String>,
}

/// Where this identity lives.
///
/// The project was renamed from `gage` to `gage`, and **nothing on
/// disk moves**. An identity key is the one file whose loss cannot be
/// undone: every contact who confirmed your word-pairs confirmed *that* key,
/// and a rename that mislaid it would silently turn a working install into a
/// stranger. So this looks for the new home, falls back to the old one if it
/// is there, and never copies, moves or creates one to replace the other.
///
/// Both environment variables are honoured for the same reason: scripts,
/// systemd units and test suites written against `CTX_HOME` keep working.
pub fn home() -> PathBuf {
    // An empty-but-SET variable is not a path. `CTX_HOME=` in a shell sets
    // it to the empty string, `var()` returns `Ok("")`, and the first
    // version turned that into `PathBuf::from("")` -- a home of "", which
    // resolves to the current directory. A test written for the rename
    // caught it immediately, which is the only reason it is not a way to
    // scatter identity files wherever someone happened to be standing.
    let set = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    for k in ["GAGE_HOME", "COUNTERSIGN_HOME", "CTX_HOME"] {
        if let Some(v) = set(k) {
            return PathBuf::from(v);
        }
    }
    let h = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    // Newest first. The project was `ctx`, then briefly `countersign`, now
    // `gage` -- and an install from any of those eras must keep working,
    // because the identity key is the one file whose loss cannot be undone.
    // The first home that exists wins; nothing is ever copied or created to
    // replace another, so a machine that has already moved on is never
    // dragged back.
    let homes = [
        PathBuf::from(format!("{h}/.gage")),
        PathBuf::from(format!("{h}/.countersign")),
        PathBuf::from(format!("{h}/.ctx")),
    ];
    for p in &homes {
        if p.exists() {
            return p.clone();
        }
    }
    homes.into_iter().next().expect("the list is not empty")
}

/// The run this machine says it is in, for comparing against a bundle's
/// declared `context`.
///
/// Two sources, in order, and both are LOCAL. That is the whole design
/// constraint: a comparison is only worth making if one side of it is beyond
/// the sender's reach, so this reads the environment and this home and never
/// anything that arrived in a bundle.
///
/// * `GAGE_CONTEXT` in the environment, which is where a harness puts it --
///   a run label belongs to one run, and an exported variable is the thing
///   whose lifetime matches.
/// * `<home>/context`, first line, for a label that outlives a single
///   command: a ticket a machine is working through, a long-running build.
///
/// Absent or blank means there is nothing to compare, and that is reported as
/// such rather than as a mismatch -- it is the state every machine is in
/// until somebody sets one, and "no comparison was possible" must never read
/// like "the labels differ".
pub fn run_context() -> Option<String> {
    if let Some(v) = std::env::var("GAGE_CONTEXT")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    {
        return Some(v);
    }
    let f = home().join("context");
    std::fs::read_to_string(f)
        .ok()?
        .lines()
        .next()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

fn b64_32(s: &str) -> std::io::Result<[u8; 32]> {
    let v = B64
        .decode(s.trim())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    v.try_into()
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "key is not 32 bytes"))
}

/// `gage add <handle> <signpub.boxpub>`, the line `gage connect` prints.
///
/// `handle` is quoted the way a shell needs, and `full_key` is the public
/// token only. Callers that have an [`Identity`] want [`Identity::add_line`].
pub fn add_line(handle: &str, full_key: &str) -> String {
    format!(
        "gage add {} {}",
        crate::manifest::one_line(&crate::manifest::shell_word(handle)),
        full_key
    )
}

/// The one normalisation every contact lookup applies to a key half.
///
/// Every reader of `contacts.json` by key goes through this, and nothing
/// else: `knows`, `fingerprint_for`, `is_confirmed`, the encryption-key
/// lookup behind `seal` and `fingerprint`, the `add` guard. They used to
/// disagree -- some trimmed, some looked a string up exactly -- and that
/// disagreement was H1: `<victim sign><SPACE>` missed the victim in the
/// exact lookups and hit them in the trimming ones, so one stored entry
/// was read as two different contacts depending on who asked.
///
/// Trimming is the right rule because it is a no-op on every key gage has
/// ever written: those are standard base64, which has no whitespace in it.
/// A canonical key is a fixed point, so no existing contact moves.
pub fn norm_key(k: &str) -> &str {
    k.trim()
}

/// Is this key half exactly as gage writes it, so it may be FILED?
///
/// Standard base64 that decodes, with no whitespace anywhere. That is the
/// whole of "canonical", because the decoder is the strict standard engine:
/// padding is required and trailing bits must be zero, so each byte string
/// has exactly one accepted spelling. Whitespace is the only alias it ever
/// tolerated, and only because `b64_decode_ok` trims before decoding.
pub fn key_half_is_canonical(k: &str) -> bool {
    !k.is_empty() && !k.chars().any(char::is_whitespace) && crate::bundle::b64_decode_ok(k)
}

/// Split a `signpub.boxpub` token for LOOKING UP a key. The signing key alone
/// is still accepted, because contacts added before encryption existed only
/// have that one -- they can be verified but not sealed to.
///
/// Each half goes through [`norm_key`], so a lookup from a padded token reads
/// the same entry an unpadded one does. Never use this to decide what to
/// file: that is [`split_key_to_file`], which refuses instead.
pub fn split_key(token: &str) -> (String, Option<String>) {
    let t = token.trim();
    match t.split_once('.') {
        Some((a, b)) if !norm_key(b).is_empty() => {
            (norm_key(a).to_string(), Some(norm_key(b).to_string()))
        }
        _ => (t.to_string(), None),
    }
}

/// Split a token that is about to be written to the contact list, refusing
/// any half that is not canonical rather than cleaning it up.
///
/// Whitespace round the WHOLE token is a paste (a trailing newline, spaces
/// from a chat) and is dropped. Whitespace INSIDE it -- either side of the
/// dot -- is never something gage printed, so the token was edited, and the
/// one known reason to edit it is H1: a signing key with a space after it
/// filed a second entry for a contact you already had. Refusing names the
/// problem; quietly trimming would accept a doctored token as though it were
/// the real one.
pub fn split_key_to_file(token: &str) -> Result<(String, Option<String>), String> {
    let t = token.trim();
    let (sign, boxpub) = match t.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (t, None),
    };
    let check = |half: &str, what: &str| -> Result<(), String> {
        if half.chars().any(char::is_whitespace) {
            return Err(format!(
                "that {what} has whitespace inside it. gage never prints a key that way, \
                 so the token was changed after it was copied -- and a padded key is how a \
                 second entry for someone already on your list gets filed. Ask them for \
                 their `gage whoami` line again and paste it whole."
            ));
        }
        if !key_half_is_canonical(half) {
            return Err(format!("that {what} is not valid base64"));
        }
        Ok(())
    };
    check(sign, "signing key")?;
    if let Some(b) = boxpub {
        check(b, "encryption key")?;
    }
    Ok((sign.to_string(), boxpub.map(str::to_string)))
}

fn urandom32() -> std::io::Result<[u8; 32]> {
    let mut buf = [0u8; 32];
    let mut f = fs::File::open("/dev/urandom")?;
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// What `gage rotate` hands you to give to your contacts.
pub struct RotationNotice {
    pub old_key: String,
    pub new_key: String,
    pub json: String,
}

impl Identity {
    /// Create a new keypair. Refuses to clobber an existing one: silently
    /// replacing a key would make every bundle you ever sent unverifiable,
    /// and `gage rotate` is the operation that does it properly.
    /// Create an identity, naming it after its own key when no name is given.
    ///
    /// LocalSend never asks you to pick a name, and that is most of why
    /// opening it feels like nothing. The difference here is that the name is
    /// DERIVED from the signing key rather than drawn at random, so it is one
    /// nobody chooses -- which makes it a slightly better label than a random
    /// one, at no cost to the person. It is still only a label: 16 bits, and
    /// grindable, so nothing is ever confirmed against it. See `words`.
    pub fn create_named(handle: Option<&str>) -> std::io::Result<Self> {
        match handle {
            Some(h) => Self::create(h),
            None => {
                // The name comes from the key, so the key has to exist
                // first. Created under a placeholder and renamed, rather
                // than generating a seed out here and duplicating the write
                // path that `create` already gets right.
                let me = Self::create("unnamed")?;
                let label = crate::words::label(&me.public_b64());
                fs::write(home().join("handle"), &label)?;
                Ok(Self {
                    handle: label,
                    ..me
                })
            }
        }
    }

    pub fn create(handle: &str) -> std::io::Result<Self> {
        let dir = home();
        fs::create_dir_all(&dir)?;
        // The key is 0600, but everything AROUND it was 0644 inside a 0755
        // directory: contacts, the journal, and every bundle in inbox/. On a
        // shared machine another local user could read who you talk to and
        // what they sent, which is most of what a sealed envelope exists to
        // keep from the relay. Set on the home itself, so it covers what is
        // written later rather than needing a rule per file.
        set_private_dir(&dir)?;
        let kp = dir.join("identity.key");
        if kp.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "{} already exists. To replace your key use `gage rotate`, which \
                     keeps the old one on record so your past bundles stay verifiable.",
                    kp.display()
                ),
            ));
        }
        let seed = urandom32()?;
        let box_seed = urandom32()?;
        let stored = StoredKeys {
            v: 3,
            sign_seed: B64.encode(seed),
            box_secret: B64.encode(box_seed),
            retired: Vec::new(),
        };
        write_store_new(&kp, &stored)?;
        fs::write(dir.join("handle"), handle)?;
        Ok(Self {
            handle: handle.to_string(),
            signing: SigningKey::from_bytes(&seed),
            sealing: crypto_box::SecretKey::from_bytes(box_seed),
            retired: Vec::new(),
        })
    }

    /// Mint a new keypair and push the current one onto the retired list.
    ///
    /// The notice is signed by BOTH keys. The new signature says "this is who
    /// I am now"; the old one says "and I am the same party you already
    /// trusted", which is the only part a recipient could not have got from a
    /// stranger. For a compromised key the old signature is omitted on
    /// purpose: a thief can produce it, so including it would dress up a
    /// notice that proves nothing as one that proves something.
    pub fn rotate(compromised: bool, at: &str) -> std::io::Result<(Self, RotationNotice)> {
        let dir = home();
        let kp = dir.join("identity.key");
        let old = Self::load()?;
        let old_sign_pub = old.public_b64();
        let old_full = old.full_key();

        let seed = urandom32()?;
        let box_seed = urandom32()?;
        let new_signing = SigningKey::from_bytes(&seed);
        let new_sealing = crypto_box::SecretKey::from_bytes(box_seed);
        let new_full = format!(
            "{}.{}",
            B64.encode(new_signing.verifying_key().to_bytes()),
            B64.encode(new_sealing.public_key().as_bytes())
        );

        let reason = if compromised {
            "compromised"
        } else {
            "rotated"
        };
        // The signed statement binds old key, new key, handle and time
        // together. Omitting any one of them would let a notice be replayed:
        // without the old key it could be aimed at a different contact,
        // without the time an older notice could be used to roll a key back.
        let claim = serde_json::json!({
            "v": 1,
            "old_key": old_full,
            "new_key": new_full,
            "handle": old.handle,
            "at": at,
            "reason": reason,
        });
        let claim_bytes = serde_json::to_vec(&claim)?;
        // Countersigned ALWAYS, compromise included, and signed here before
        // the old secrets are dropped below.
        //
        // The first version omitted it on compromise, reasoning that a thief
        // could produce it so it proved nothing. That inverted the signal.
        // Possession is the one bit a stranger cannot fake: anyone can send a
        // notice with no countersignature, only the key holder can send one
        // with it. Worse, the thief's best move was an ordinary
        // `reason: "rotated"` notice -- countersigned, and therefore the one
        // the receiver would apply -- while the honest victim's unsigned
        // compromise notice was the one it refused. The receiver now gets the
        // signature in both cases, and is told what it does and does not
        // prove.
        let notice = serde_json::json!({
            "claim": String::from_utf8_lossy(&claim_bytes),
            "sig_new": B64.encode(new_signing.sign(&claim_bytes).to_bytes()),
            "sig_old": old.sign_b64(&claim_bytes),
        });

        let mut retired = vec![StoredRetired {
            retired_at: at.to_string(),
            sign_pub: old_sign_pub.clone(),
            box_pub: old.box_public_b64(),
            reason: reason.to_string(),
            sign_seed: (!compromised).then(|| B64.encode(old.signing.to_bytes())),
            box_secret: (!compromised).then(|| B64.encode(old.sealing.to_bytes())),
        }];
        for r in &old.retired {
            retired.push(StoredRetired {
                retired_at: r.retired_at.clone(),
                sign_pub: r.sign_pub.clone(),
                box_pub: r.box_pub.clone(),
                reason: r.reason.clone(),
                sign_seed: r.signing.as_ref().map(|k| B64.encode(k.to_bytes())),
                box_secret: r.sealing.as_ref().map(|k| B64.encode(k.to_bytes())),
            });
        }
        let stored = StoredKeys {
            v: 3,
            sign_seed: B64.encode(seed),
            box_secret: B64.encode(box_seed),
            retired,
        };
        write_store(&kp, &stored)?;
        let me = Self::load()?;
        Ok((
            me,
            RotationNotice {
                old_key: old_full,
                new_key: new_full,
                json: serde_json::to_string_pretty(&notice)?,
            },
        ))
    }

    pub fn load() -> std::io::Result<Self> {
        let dir = home();
        let kp = dir.join("identity.key");
        // Said here rather than at each caller, because every command that
        // needs an identity reaches this line and the bare io error -- "No
        // such file or directory (os error 2)" -- was what a brand-new user
        // got from their first `gage send`. It names no file and no next
        // step, and reads as a broken tool rather than as a missing setup
        // step. Found by walking the documented path from an empty home.
        if !kp.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "you have no gage identity yet ({} does not exist).\n  \
                     Make one with:  gage init <a-name-for-yourself>\n  \
                     Or `gage connect` to make one and print the line you send \
                     a colleague.",
                    kp.display()
                ),
            ));
        }
        let raw = fs::read_to_string(&kp)?;
        let handle = fs::read_to_string(dir.join("handle"))
            .unwrap_or_else(|_| "unknown".into())
            .trim()
            .to_string();

        // v2/v3 are JSON. A v1 file is a bare base64 signing seed from before
        // encryption existed: upgrade it in place by ADDING a sealing key and
        // keeping the signing seed, so the upgrade is not a key change.
        if let Ok(st) = serde_json::from_str::<StoredKeys>(&raw) {
            let seed = b64_32(&st.sign_seed)?;
            let bs = b64_32(&st.box_secret)?;
            let mut retired = Vec::new();
            for r in &st.retired {
                retired.push(RetiredSelf {
                    retired_at: r.retired_at.clone(),
                    sign_pub: r.sign_pub.clone(),
                    box_pub: r.box_pub.clone(),
                    reason: r.reason.clone(),
                    signing: r
                        .sign_seed
                        .as_deref()
                        .and_then(|s| b64_32(s).ok())
                        .map(|s| SigningKey::from_bytes(&s)),
                    sealing: r
                        .box_secret
                        .as_deref()
                        .and_then(|s| b64_32(s).ok())
                        .map(crypto_box::SecretKey::from_bytes),
                });
            }
            return Ok(Self {
                handle,
                signing: SigningKey::from_bytes(&seed),
                sealing: crypto_box::SecretKey::from_bytes(bs),
                retired,
            });
        }
        let seed = b64_32(raw.trim())?;
        let box_seed = urandom32()?;
        let stored = StoredKeys {
            v: 3,
            sign_seed: B64.encode(seed),
            box_secret: B64.encode(box_seed),
            retired: Vec::new(),
        };
        write_store(&kp, &stored)?;
        eprintln!("gage: added an encryption key to this identity; your signing key is unchanged");
        Ok(Self {
            handle,
            signing: SigningKey::from_bytes(&seed),
            sealing: crypto_box::SecretKey::from_bytes(box_seed),
            retired: Vec::new(),
        })
    }

    pub fn public_b64(&self) -> String {
        B64.encode(self.signing.verifying_key().to_bytes())
    }

    pub fn box_public_b64(&self) -> String {
        B64.encode(self.sealing.public_key().as_bytes())
    }

    /// What you hand a colleague: both public keys, one token.
    pub fn full_key(&self) -> String {
        format!("{}.{}", self.public_b64(), self.box_public_b64())
    }

    /// The command a colleague runs.
    ///
    /// The same string `gage connect` prints, without the four-space indent
    /// that only sets it in from the terminal margin. The handle is shell-quoted
    /// the same way, and the token is `full_key` — both public halves, nothing
    /// from `identity.key`.
    pub fn add_line(&self) -> String {
        crate::identity::add_line(&self.handle, &self.full_key())
    }

    pub fn retired(&self) -> &[RetiredSelf] {
        &self.retired
    }

    /// Sign a relay challenge for one of your mailboxes, current or retired.
    /// Returns None for a mailbox whose secret has been dropped.
    pub fn sign_for_box(&self, box_pub: &str, msg: &[u8]) -> Option<String> {
        if box_pub == self.box_public_b64() {
            return Some(self.sign_b64(msg));
        }
        self.retired
            .iter()
            .find(|r| r.box_pub == box_pub)
            .and_then(|r| r.sign_b64(msg))
    }

    /// Try the current sealing key, then retired ones.
    ///
    /// Order matters only for speed, not correctness: a sealed box either
    /// opens under a given secret or it does not, so there is no ambiguity to
    /// resolve. An envelope that opens under a RETIRED key still says nothing
    /// about who sent it -- `gage open` and the inner signature do that.
    pub fn unseal(&self, ct: &[u8]) -> Result<Vec<u8>, &'static str> {
        if let Ok(pt) = self.sealing.unseal(ct) {
            return Ok(pt);
        }
        for r in &self.retired {
            if let Some(k) = &r.sealing
                && let Ok(pt) = k.unseal(ct)
            {
                return Ok(pt);
            }
        }
        Err("decryption failed: not sealed to your key")
    }

    pub fn sign_b64(&self, msg: &[u8]) -> String {
        B64.encode(self.signing.sign(msg).to_bytes())
    }
}

/// Write the key file through a temp file and a rename.
///
/// Rotation rewrites the file that holds BOTH the new key and the only copy
/// of the old secrets. A half-written file there is not an inconvenience, it
/// is a destroyed identity, so the new contents are complete on disk before
/// anything replaces the old ones.
/// The public halves an `identity.key` file describes, without installing it.
///
/// Exists for `gage restore-identity`, which has to show the word-pair
/// fingerprint of what a backup holds BEFORE it writes anything -- so it
/// cannot go through `Identity::load`, which reads the home it would be
/// about to overwrite.
pub fn public_halves_of(key_json: &str) -> Result<(String, String), String> {
    let st: StoredKeys = serde_json::from_str(key_json).map_err(|_| {
        "the key material in this backup is not in a form this gage knows".to_string()
    })?;
    let seed = b64_32(&st.sign_seed).map_err(|_| "the signing seed is not 32 bytes".to_string())?;
    let bs =
        b64_32(&st.box_secret).map_err(|_| "the encryption secret is not 32 bytes".to_string())?;
    let sign = B64.encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
    let boxpub = B64.encode(
        crypto_box::SecretKey::from_bytes(bs)
            .public_key()
            .as_bytes(),
    );
    Ok((sign, boxpub))
}

fn write_store(kp: &Path, st: &StoredKeys) -> std::io::Result<()> {
    let tmp = kp.with_extension(format!(
        "{}.{}.tmp",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    fs::write(&tmp, serde_json::to_vec_pretty(st)?)?;
    set_private(&tmp)?;
    fs::rename(&tmp, kp)?;
    set_private(kp)
}

static NEXT_TEMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn write_store_new(kp: &Path, st: &StoredKeys) -> std::io::Result<()> {
    let tmp = kp.with_extension(format!(
        "{}.{}.new",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let result = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(st)?)?;
        set_private(&tmp)?;
        f.sync_all()?;
        drop(f);
        // A hard link is an atomic create-if-absent on the same filesystem.
        // Unlike rename, it cannot replace an identity another process just created.
        fs::hard_link(&tmp, kp)?;
        fs::remove_file(&tmp)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(unix)]
fn set_private(p: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(0o600))
}

/// 0700 on the gage home. Only ever applied at creation: tightening a home
/// that already exists is a change to someone's filesystem they did not ask
/// for, and belongs to a command that says so rather than to every run.
#[cfg(unix)]
fn set_private_dir(p: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))
}
#[cfg(not(unix))]
fn set_private_dir(_p: &Path) -> std::io::Result<()> {
    Ok(())
}
#[cfg(not(unix))]
fn set_private(_p: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Verify a detached signature. `verify_strict` is deliberate: it rejects
/// small-order public keys, which the permissive variant accepts.
pub fn verify(pubkey_b64: &str, msg: &[u8], sig_b64: &str) -> bool {
    let Ok(pk) = B64.decode(pubkey_b64.trim()) else {
        return false;
    };
    let Ok(pk): Result<[u8; 32], _> = pk.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    let Ok(sb) = B64.decode(sig_b64.trim()) else {
        return false;
    };
    let Ok(sb): Result<[u8; 64], _> = sb.try_into() else {
        return false;
    };
    vk.verify_strict(msg, &Signature::from_bytes(&sb)).is_ok()
}

#[cfg(test)]
mod home_tests {
    use super::*;
    /// The rename must not be able to mislay an identity.
    ///
    /// Not a unit test of `home()` itself -- it reads process-wide
    /// environment, and two tests racing on `set_var` is a worse bug than
    /// the one being tested. This pins the DECISION TABLE instead, which is
    /// the part that could be got wrong, and the shell suite exercises the
    /// real function against real directories.
    /// Newest-first, first-existing-wins, over `[gage, countersign, ctx]`.
    fn pick(exists: [bool; 3]) -> &'static str {
        let names = ["gage", "countersign", "ctx"];
        for (i, e) in exists.iter().enumerate() {
            if *e {
                return names[i];
            }
        }
        names[0]
    }

    #[test]
    fn a_home_from_any_era_is_still_found() {
        // The cases that matter: installs predating each rename.
        assert_eq!(pick([false, false, true]), "ctx");
        assert_eq!(pick([false, true, false]), "countersign");
        // Already moved on: never dragged back to an older one.
        assert_eq!(pick([true, true, true]), "gage");
        assert_eq!(pick([true, false, true]), "gage");
        assert_eq!(pick([false, true, true]), "countersign");
        // Fresh machine gets the current name.
        assert_eq!(pick([false, false, false]), "gage");
    }

    #[test]
    fn concurrent_create_cannot_replace_an_identity_file() {
        let dir = std::env::temp_dir().join(format!("gage-create-race-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let kp = dir.join("identity.key");
        let seed = [7u8; 32];
        let st = StoredKeys {
            v: 3,
            sign_seed: B64.encode(seed),
            box_secret: B64.encode([8u8; 32]),
            retired: Vec::new(),
        };
        std::fs::write(&kp, b"first-writer").unwrap();
        assert_eq!(
            write_store_new(&kp, &st).unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&kp).unwrap(), b"first-writer");
        let _ = std::fs::remove_dir_all(dir);
    }
}
