//! The key management commands: `keygen`, `pki` and `identity`.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use serde::Serialize;

use crate::config::model::Config;
use crate::error::{Error, Result};

/// Arguments of `accesspq keygen`.
#[derive(Debug, Args)]
pub struct KeygenArgs {
    /// The kind of key to generate.
    #[command(subcommand)]
    pub action: KeygenAction,
}

/// The kinds of keys.
#[derive(Debug, Subcommand)]
pub enum KeygenAction {
    /// Generate a post-quantum hybrid key pair.
    Hybrid {
        /// Name of the key, used in the file names.
        #[arg(default_value = "hybrid")]
        name: String,
        /// Write the keys in this directory.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Generate an X25519 key pair.
    X25519 {
        /// Name of the key, used in the file names.
        #[arg(default_value = "x25519")]
        name: String,
        /// Write the keys in this directory.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Generate an Ed25519 key pair.
    Ed25519 {
        /// Name of the key, used in the file names.
        #[arg(default_value = "ed25519")]
        name: String,
        /// Write the keys in this directory.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Generate the key that signs the audit trail.
    Audit {
        /// Path of the key.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

/// The description of a generated key.
#[derive(Debug, Serialize)]
pub struct KeyDescription {
    /// The algorithm of the key.
    pub algorithm: String,
    /// The path of the public key.
    pub public_key: String,
    /// The path of the private key.
    pub private_key: String,
    /// The SHA-256 fingerprint of the public key.
    pub fingerprint: String,
}

/// Generate a key.
pub fn keygen(args: KeygenArgs, _config: &Config, json: bool) -> Result<i32> {
    match args.action {
        KeygenAction::Hybrid { name, output } => {
            let directory = output.unwrap_or_else(|| crate::util::config_root().join("keys"));
            crate::util::ensure_private_dir(&directory)?;
            let kem = crate::crypto::hybrid::HybridKem::generate()?;
            let (x25519_secret, mlkem_seed) = kem.export_secrets();
            let public_path = directory.join(format!("{name}.pq.pub"));
            let private_path = directory.join(format!("{name}.pq.key"));

            crate::util::atomic_write(&public_path, &kem.public_key().to_bytes())?;
            let mut private = x25519_secret.to_vec();
            private.extend_from_slice(&mlkem_seed);
            crate::util::atomic_write(&private_path, &private)?;
            crate::util::set_private_permissions(&private_path)?;

            let description = KeyDescription {
                algorithm: "X25519 + ML-KEM-768".to_string(),
                fingerprint: hex::encode(crate::crypto::sha256(&kem.public_key().to_bytes())),
                public_key: public_path.display().to_string(),
                private_key: private_path.display().to_string(),
            };
            report(json, &description);
            Ok(0)
        }
        KeygenAction::X25519 { name, output } => {
            let directory = output.unwrap_or_else(|| crate::util::config_root().join("keys"));
            crate::util::ensure_private_dir(&directory)?;
            let secret =
                x25519_dalek::StaticSecret::random_from_rng(&mut rand::rngs::ThreadRng::default());
            let public = x25519_dalek::PublicKey::from(&secret);

            let public_path = directory.join(format!("{name}.x25519.pub"));
            let private_path = directory.join(format!("{name}.x25519.key"));
            crate::util::atomic_write(&public_path, public.as_bytes())?;
            crate::util::atomic_write(&private_path, secret.as_bytes())?;
            crate::util::set_private_permissions(&private_path)?;

            let description = KeyDescription {
                algorithm: "X25519".to_string(),
                fingerprint: hex::encode(crate::crypto::sha256(public.as_bytes())),
                public_key: public_path.display().to_string(),
                private_key: private_path.display().to_string(),
            };
            report(json, &description);
            Ok(0)
        }
        KeygenAction::Ed25519 { name, output } => {
            let directory = output.unwrap_or_else(|| crate::util::config_root().join("keys"));
            crate::util::ensure_private_dir(&directory)?;
            let mut rng = rand::rngs::ThreadRng::default();
            let signing = ed25519_dalek::SigningKey::generate(&mut rng);
            let verifying = signing.verifying_key();

            let public_path = directory.join(format!("{name}.ed25519.pub"));
            let private_path = directory.join(format!("{name}.ed25519.key"));
            crate::util::atomic_write(&public_path, verifying.as_bytes())?;
            crate::util::atomic_write(&private_path, signing.as_bytes())?;
            crate::util::set_private_permissions(&private_path)?;

            let description = KeyDescription {
                algorithm: "Ed25519".to_string(),
                fingerprint: hex::encode(crate::crypto::sha256(verifying.as_bytes())),
                public_key: public_path.display().to_string(),
                private_key: private_path.display().to_string(),
            };
            report(json, &description);
            Ok(0)
        }
        KeygenAction::Audit { output } => {
            let path = output.unwrap_or_else(|| crate::util::audit_root().join("audit.key"));
            if let Some(parent) = path.parent() {
                crate::util::ensure_private_dir(parent)?;
            }
            let key = crate::audit::log::generate_key(&path)?;
            let description = KeyDescription {
                algorithm: "Ed25519".to_string(),
                fingerprint: hex::encode(crate::crypto::sha256(key.as_bytes())),
                public_key: path.display().to_string(),
                private_key: path.display().to_string(),
            };
            report(json, &description);
            Ok(0)
        }
    }
}

fn report(json: bool, description: &KeyDescription) {
    crate::cli::output(json, description, |value| {
        println!("algorithm       : {}", value.algorithm);
        println!("public key      : {}", value.public_key);
        println!("private key     : {}", value.private_key);
        println!("fingerprint     : {}", value.fingerprint);
    });
}

/// Arguments of `accesspq pki`.
#[derive(Debug, Args)]
pub struct PkiArgs {
    /// The operation to perform.
    #[command(subcommand)]
    pub action: PkiAction,
}

/// The operations of `accesspq pki`.
#[derive(Debug, Subcommand)]
pub enum PkiAction {
    /// Create the certificate authority.
    Init {
        /// Name of the authority.
        #[arg(default_value = "AccessPQ Local CA")]
        name: String,
        /// The algorithm of the key: `p256` or `ed25519`.
        ///
        /// Ed25519 is the default: the signed directory of an
        /// organisation requires an Ed25519 authority.
        #[arg(long, default_value = "ed25519")]
        key_type: String,
        /// Directory of the authority.
        #[arg(short, long)]
        root: Option<PathBuf>,
    },
    /// Issue a certificate.
    Issue {
        /// Common name of the certificate.
        common_name: String,
        /// Validity, in days.
        #[arg(long, default_value_t = 365)]
        days: i64,
        /// Subject alternative name. Can be repeated.
        #[arg(long = "san")]
        sans: Vec<String>,
        /// The algorithm of the key.
        #[arg(long, default_value = "p256")]
        key_type: String,
        /// What the certificate may be used for: `server`, `client` or `both`.
        ///
        /// `client` is what mutual TLS asks for on the client side; `both`
        /// (the default) suits a device that serves and connects.
        #[arg(long, default_value = "both")]
        usage: String,
        /// Directory of the authority.
        #[arg(short, long)]
        root: Option<PathBuf>,
    },
    /// Bind a name to an identity, in the directory of the organisation.
    Bind {
        /// Name of the local identity.
        #[arg(long, default_value = "default")]
        identity: String,
        /// The name of the member, unique inside the organisation.
        #[arg(long)]
        name: String,
        /// Directory of the authority.
        #[arg(short, long)]
        root: Option<PathBuf>,
    },
    /// Produce the signed directory of the organisation.
    Directory {
        /// The name of the organisation.
        #[arg(long, default_value = "AccessPQ")]
        organization: String,
        /// Write the directory to this file.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Directory of the authority.
        #[arg(short, long)]
        root: Option<PathBuf>,
    },
    /// Revoke a certificate.
    Revoke {
        /// Common name of the certificate.
        common_name: String,
        /// Reason of the revocation.
        #[arg(long, default_value = "unspecified")]
        reason: String,
        /// Directory of the authority.
        #[arg(short, long)]
        root: Option<PathBuf>,
    },
    /// List the issued certificates.
    List {
        /// Directory of the authority.
        #[arg(short, long)]
        root: Option<PathBuf>,
    },
    /// Show the certificate revocation list.
    Crl {
        /// Directory of the authority.
        #[arg(short, long)]
        root: Option<PathBuf>,
    },
    /// Export the certificate authority.
    Export {
        /// The format: `pem` or `der`.
        #[arg(long, default_value = "pem")]
        format: String,
        /// Directory of the authority.
        #[arg(short, long)]
        root: Option<PathBuf>,
    },
}

/// Manage the certificate authority.
pub fn pki(args: PkiArgs, config: &Config, json: bool) -> Result<i32> {
    let _ = config;
    match args.action {
        PkiAction::Init {
            name,
            key_type,
            root,
        } => {
            let pki = open_pki(root)?;
            let key_type = crate::pki::KeyType::parse(&key_type)?;
            let record = pki.init(&name, key_type)?;
            crate::cli::output(json, &record, |value| {
                println!("authority       : {}", value.common_name);
                println!("fingerprint     : {}", value.fingerprint);
                println!("valid until     : {}", value.not_after);
                println!("root            : {}", pki.root().display());
            });
            Ok(0)
        }
        PkiAction::Issue {
            common_name,
            days,
            sans,
            key_type,
            usage,
            root,
        } => {
            let pki = open_pki(root)?;
            let key_type = crate::pki::KeyType::parse(&key_type)?;
            let usage = crate::pki::Usage::parse(&usage)?;
            let record = pki.issue_for(&common_name, days, &sans, key_type, usage)?;
            crate::cli::output(json, &record, |value| {
                println!("common name     : {}", value.common_name);
                println!("serial          : {}", value.serial);
                println!("valid from      : {}", value.not_before);
                println!("valid until     : {}", value.not_after);
                println!("fingerprint     : {}", value.fingerprint);
                if !value.sans.is_empty() {
                    println!("subject alt.    : {}", value.sans.join(", "));
                }
            });
            Ok(0)
        }
        PkiAction::Bind {
            identity,
            name,
            root,
        } => {
            let store = crate::identity::store::IdentityStore::default_location()?;
            let local = store.load(&identity)?;
            let pki = open_pki(root)?;
            let binding = pki.bind_identity(&name, &local.public)?;
            println!("bound name     : {}", binding.name);
            println!("identifier     : {}", binding.identifier);
            println!("fingerprint    : {}", binding.fingerprint);
            println!("the name is now unique in the directory of the authority");
            Ok(0)
        }
        PkiAction::Directory {
            organization,
            output,
            root,
        } => {
            let pki = open_pki(root)?;
            let directory = pki.directory(&organization)?;
            let text = serde_json::to_string_pretty(&directory)
                .map_err(|e| Error::other(format!("cannot serialise the directory: {e}")))?;
            match &output {
                Some(path) => {
                    crate::util::atomic_write(path, text.as_bytes())?;
                    println!("directory      : {}", path.display());
                    println!("organization   : {}", directory.organization);
                    println!("entries        : {}", directory.entries.len());
                    println!("signed by      : {}", directory.authority);
                    println!("share it with the members, and import it with:");
                    println!(
                        "  accesspq identity trust --input {0} --ca <ca.crt>",
                        path.display()
                    );
                }
                None => print!("{text}"),
            }
            Ok(0)
        }
        PkiAction::Revoke {
            common_name,
            reason,
            root,
        } => {
            let pki = open_pki(root)?;
            pki.revoke(&common_name, &reason)?;
            println!("revoked {common_name} ({reason})");
            Ok(0)
        }
        PkiAction::List { root } => {
            let pki = open_pki(root)?;
            let records = pki.list()?;
            // The validity that is shown is the one written in each
            // certificate, read back from the file. The index is a cache:
            // when the two disagree, the certificate wins and the difference
            // is reported.
            let authority = pki.authority_validity().ok();
            crate::cli::output(json, &records, |values| {
                if let Some((_, not_after)) = authority {
                    println!(
                        "authority valid until {}{}",
                        crate::util::format_rfc3339(not_after),
                        if crate::util::now_secs() >= not_after {
                            "  (EXPIRED)"
                        } else {
                            ""
                        }
                    );
                }
                for record in values {
                    let declared = pki
                        .certificate_validity(&record.common_name)
                        .ok()
                        .map(|(_, end)| crate::util::format_rfc3339(end));
                    let validity = declared.unwrap_or_else(|| record.not_after.clone());
                    let expired = pki
                        .certificate_validity(&record.common_name)
                        .ok()
                        .is_some_and(|(_, end)| crate::util::now_secs() >= end);
                    println!(
                        "{:<32} {:<12} until {:<22} {}",
                        record.common_name,
                        if record.revoked {
                            "revoked"
                        } else if expired {
                            "EXPIRED"
                        } else {
                            "valid"
                        },
                        validity,
                        record.fingerprint
                    );
                }
            });
            Ok(0)
        }
        PkiAction::Crl { root } => {
            let pki = open_pki(root)?;
            print!("{}", pki.crl()?);
            Ok(0)
        }
        PkiAction::Export { format, root } => {
            let pki = open_pki(root)?;
            let format = crate::pki::ExportFormat::parse(&format)?;
            print!("{}", pki.export(format)?);
            Ok(0)
        }
    }
}

/// Open the certificate authority.
fn open_pki(root: Option<PathBuf>) -> Result<crate::pki::Pki> {
    match root {
        Some(root) => crate::pki::Pki::open(&root),
        None => crate::pki::Pki::default_location(),
    }
}

/// Arguments of `accesspq identity`.
#[derive(Debug, Args)]
pub struct IdentityArgs {
    /// The operation to perform.
    #[command(subcommand)]
    pub action: IdentityAction,
}

/// The operations of `accesspq identity`.
#[derive(Debug, Subcommand)]
pub enum IdentityAction {
    /// Create an identity.
    Create {
        /// Name of the identity.
        name: Option<String>,
        /// Name of the identity, as an option.
        #[arg(long = "name", value_name = "NAME")]
        name_option: Option<String>,
        /// Replace an existing identity of the same name.
        #[arg(long)]
        force: bool,
        /// Encrypt the private material with a passphrase.
        ///
        /// The passphrase is asked on the terminal, and again every time
        /// the identity is used. It may be given in the environment, in
        /// `ACCESSPQ_IDENTITY_PASSPHRASE`, for the scripts.
        #[arg(long)]
        encrypt: bool,
    },
    /// List the identities.
    List,
    /// Show an identity.
    Show {
        /// Name of the identity.
        name: String,
    },
    /// Export an identity.
    Export {
        /// Name of the identity.
        name: String,
        /// Path of the exported file.
        #[arg(short, long)]
        output: PathBuf,
        /// Encrypt the file with a passphrase.
        #[arg(long)]
        encrypt: bool,
    },
    /// Import an identity.
    Import {
        /// Path of the file to import.
        #[arg(short, long)]
        input: PathBuf,
        /// Passphrase of an encrypted file.
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Delete an identity.
    Delete {
        /// Name of the identity.
        name: String,
    },
    /// Add a contact.
    Add {
        /// Name of the local identity.
        #[arg(long, default_value = "default")]
        identity: String,
        /// Path of the file holding the public identity.
        #[arg(short, long)]
        input: Option<PathBuf>,
        /// The contact to add an alias to, when it is already known.
        ///
        /// The identifier alone does not carry the public key: the key
        /// comes from a file, from a directory, or from the peer itself.
        #[arg(long)]
        peer: Option<String>,
        /// Alias of the contact: a local name, unique in the book.
        #[arg(short, long)]
        alias: Option<String>,
    },
    /// Remove a contact, or one of its aliases.
    Remove {
        /// Name of the local identity.
        #[arg(long, default_value = "default")]
        identity: String,
        /// The contact to remove.
        peer: String,
    },
    /// Trust the directory of an organisation.
    Trust {
        /// Path of the signed directory.
        #[arg(short, long)]
        input: PathBuf,
        /// The certificate of the authority that signed the directory.
        ///
        /// The long name only: the short name `-c` is already used by the
        /// global `--config` option.
        #[arg(long = "ca")]
        ca: PathBuf,
    },
    /// List the trusted directories.
    Trusted,
    /// The optional federated directory of the control plane.
    Directory {
        /// The operation to perform.
        #[command(subcommand)]
        action: DirectoryAction,
    },
    /// List the contacts.
    Contacts {
        /// Name of the local identity.
        #[arg(long, default_value = "default")]
        identity: String,
    },
    /// Compute the verification string of a contact.
    Verify {
        /// Name of the local identity.
        #[arg(long, default_value = "default")]
        identity: String,
        /// Identifier of the remote identity.
        #[arg(long)]
        peer: String,
        /// The method: `sas` or `qr`.
        #[arg(long, default_value = "sas")]
        method: String,
    },
}

/// The operations of `accesspq identity directory`.
#[derive(Debug, Subcommand)]
pub enum DirectoryAction {
    /// Publish the identity in the directory of the control plane.
    Publish {
        /// URL of the control plane.
        #[arg(long, default_value = "http://127.0.0.1:9100")]
        control: String,
        /// Name of the local identity.
        #[arg(long, default_value = "default")]
        identity: String,
        /// The name to publish, when it differs from the name of the
        /// identity.
        #[arg(long)]
        name: Option<String>,
        /// The scope of the name.
        #[arg(long)]
        organization: Option<String>,
    },
    /// Resolve a name in the directory of the control plane.
    Lookup {
        /// URL of the control plane.
        #[arg(long, default_value = "http://127.0.0.1:9100")]
        control: String,
        /// The name to resolve.
        name: String,
        /// Add the resolved identity to the contact book.
        #[arg(long)]
        add: bool,
        /// Name of the local identity.
        #[arg(long, default_value = "default")]
        identity: String,
    },
    /// List the entries of the directory of the control plane.
    List {
        /// URL of the control plane.
        #[arg(long, default_value = "http://127.0.0.1:9100")]
        control: String,
    },
}

/// The description of an identity.
#[derive(Debug, Serialize)]
pub struct IdentityDescription {
    /// The name.
    pub name: String,
    /// The identifier, `name@fingerprint`.
    pub identifier: String,
    /// The fingerprint.
    pub fingerprint: String,
    /// The public keys, in hexadecimal.
    pub ed25519: String,
    /// The X25519 public key, in hexadecimal.
    pub x25519: String,
    /// The ML-KEM-768 encapsulation key, in hexadecimal.
    pub mlkem: String,
}

/// Manage the identities.
pub fn identity(args: IdentityArgs, config: &Config, json: bool) -> Result<i32> {
    let _ = config;
    let store = crate::identity::store::IdentityStore::default_location()?;

    match args.action {
        IdentityAction::Create {
            name,
            name_option,
            force,
            encrypt,
        } => {
            let name = name
                .or(name_option)
                .ok_or_else(|| Error::usage("the name of the identity is required"))?;
            let identity = if encrypt {
                let passphrase = crate::identity::store::read_passphrase_for_creation()?;
                store.create_encrypted(&name, &passphrase)?
            } else {
                store.create_with(&name, force)?
            };
            let description = describe(&identity.public);
            crate::cli::output(json, &description, |value| {
                println!("name            : {}", value.name);
                println!("identifier      : {}", value.identifier);
                println!("fingerprint     : {}", value.fingerprint);
            });
            Ok(0)
        }
        IdentityAction::List => {
            let identities = store.list()?;
            crate::cli::output(json, &identities, |values| {
                for identity in values {
                    println!("{:<40} {}", identity.identifier(), identity.fingerprint());
                }
            });
            Ok(0)
        }
        IdentityAction::Show { name } => {
            let identity = store.load(&name)?;
            let description = describe(&identity.public);
            crate::cli::output(json, &description, |value| {
                println!("name            : {}", value.name);
                println!("identifier      : {}", value.identifier);
                println!("fingerprint     : {}", value.fingerprint);
                println!("ed25519         : {}", value.ed25519);
                println!("x25519          : {}", value.x25519);
                println!("mlkem           : {}", value.mlkem);
            });
            Ok(0)
        }
        IdentityAction::Export {
            name,
            output,
            encrypt,
        } => {
            let passphrase = if encrypt {
                Some(read_passphrase()?)
            } else {
                None
            };
            store.export(&name, &output, passphrase.as_deref())?;
            println!("exported to {}", output.display());
            Ok(0)
        }
        IdentityAction::Import { input, passphrase } => {
            let identity = match passphrase {
                Some(passphrase) => store.import_encrypted(&input, &passphrase)?,
                None => store.import(&input)?,
            };
            println!("imported {}", identity.public.identifier());
            Ok(0)
        }
        IdentityAction::Delete { name } => {
            store.delete(&name)?;
            println!("deleted {name}");
            Ok(0)
        }
        IdentityAction::Add {
            identity,
            input,
            peer,
            alias,
        } => {
            let local = store.load(&identity)?;

            // The alias of a contact that is already known.
            if let (Some(peer), Some(alias)) = (&peer, &alias)
                && input.is_none()
            {
                store.add_alias(peer, alias)?;
                println!("alias added    : {alias}");
                println!("contact        : {peer}");
                return Ok(0);
            }

            let input = input.ok_or_else(|| {
                Error::usage("the file of the public identity is required: use --input")
            })?;
            let text = crate::util::read_to_string(&input)?;
            // Both sharing formats are accepted: the exported record and
            // the public document written beside the identity.
            let remote = crate::identity::parse_public_identity(&text)
                .map_err(|e| Error::other(format!("invalid public identity: {e}")))?;
            store.add_contact(remote.clone(), alias.clone())?;
            let sas = crate::identity::sas(&local.public, &remote);
            println!("contact added  : {}", remote.identifier());
            if let Some(alias) = &alias {
                println!("alias          : {alias}");
            }
            println!("safety number  : {sas}");
            println!("verify it      : accesspq identity verify --identity {identity} \\");
            println!(
                "                   --peer {} --method sas",
                remote.identifier()
            );
            Ok(0)
        }
        IdentityAction::Remove { identity, peer } => {
            let _ = store.load(&identity)?;
            if store.remove_contact(&peer)? {
                println!("removed        : {peer}");
                Ok(0)
            } else {
                Err(Error::not_found(format!("no contact matches {peer:?}")))
            }
        }
        IdentityAction::Trust { input, ca } => {
            let text = crate::util::read_to_string(&input)?;
            let directory: crate::identity::directory::OrganizationDirectory =
                serde_json::from_str(&text)
                    .map_err(|e| Error::other(format!("invalid directory: {e}")))?;
            let certificate = crate::util::read_to_string(&ca)?;
            // The signature of the authority is verified before the names
            // are trusted.
            directory.verify(&certificate)?;
            let store = crate::identity::directory::DirectoryStore::default_location();
            store.save(&directory)?;
            println!("trusted        : {}", directory.organization);
            println!("authority      : {}", directory.authority);
            println!("entries        : {}", directory.entries.len());
            println!("the names of this directory are now resolved locally");
            Ok(0)
        }
        IdentityAction::Directory { action } => directory(action, json, config),
        IdentityAction::Trusted => {
            let store = crate::identity::directory::DirectoryStore::default_location();
            let directories = store.list()?;
            let description: Vec<serde_json::Value> = directories
                .values()
                .map(|directory| {
                    serde_json::json!({
                        "organization": directory.organization,
                        "authority": directory.authority,
                        "authority_fingerprint": directory.authority_fingerprint,
                        "entries": directory.entries.len(),
                        "issued_at": directory.issued_at,
                    })
                })
                .collect();
            crate::cli::output(json, &description, |values| {
                if values.is_empty() {
                    println!("no directory is trusted");
                    return;
                }
                for value in values {
                    println!(
                        "{:<28} {:<24} {} entries",
                        value["organization"].as_str().unwrap_or("-"),
                        value["authority"].as_str().unwrap_or("-"),
                        value["entries"].as_u64().unwrap_or(0)
                    );
                }
            });
            Ok(0)
        }
        IdentityAction::Contacts { identity } => {
            let _ = store.load(&identity)?;
            let contacts = store.contacts()?;
            let mut entries: Vec<_> = contacts.contacts.values().collect();
            entries.sort_by(|a, b| {
                a.public
                    .name
                    .to_lowercase()
                    .cmp(&b.public.name.to_lowercase())
            });
            let description = contacts_description(&entries);
            crate::cli::output(json, &description, |values| {
                if values.is_empty() {
                    println!("the contact book is empty");
                    return;
                }
                for value in values {
                    let state = if value.verified {
                        String::from("verified")
                    } else if let Some(organization) = &value.certified_by {
                        format!("certified by {organization}")
                    } else {
                        String::from("unverified")
                    };
                    let aliases = if value.aliases.is_empty() {
                        String::from("-")
                    } else {
                        value.aliases.join(", ")
                    };
                    println!("{:<24} {:<28} {}", value.name, aliases, state);
                }
            });
            Ok(0)
        }
        IdentityAction::Verify {
            identity,
            peer,
            method,
        } => {
            let local = store.load(&identity)?;
            let contacts = store.contacts()?;
            let directories = crate::identity::directory::DirectoryStore::default_location();
            // The peer may be designated by its identifier, its
            // fingerprint, its display name or its nickname: the resolution
            // fails when it designates several contacts. The trusted
            // directories are searched when the peer is not a contact.
            let (remote_public, certified_by) =
                crate::identity::resolve_peer(&contacts, &directories, &peer)?;
            let remote = contacts
                .get(&remote_public.fingerprint())
                .cloned()
                .unwrap_or_else(|| crate::identity::Contact {
                    public: remote_public.clone(),
                    verified: false,
                    added_at: crate::util::now_millis(),
                    aliases: Vec::new(),
                    certified_by: certified_by.clone(),
                    verified_at: None,
                    verified_method: None,
                    notes: None,
                });
            if certified_by.is_some() {
                store.add_certified_contact(remote_public.clone(), None, certified_by.clone())?;
            }
            let method = crate::identity::VerificationMethod::parse(&method)?;
            match method {
                crate::identity::VerificationMethod::Sas => {
                    println!("{}", crate::identity::sas(&local.public, &remote.public));
                }
                crate::identity::VerificationMethod::Qr => {
                    println!("{}", crate::identity::qr_payload(&remote.public));
                }
            }
            store.verify_contact(
                &remote.public.fingerprint(),
                match method {
                    crate::identity::VerificationMethod::Sas => "sas",
                    crate::identity::VerificationMethod::Qr => "qr",
                },
            )?;
            println!("verified       : {}", remote.public.identifier());
            Ok(0)
        }
    }
}

/// Run the operations of the optional federated directory.
fn directory(
    action: DirectoryAction,
    json: bool,
    config: &crate::config::model::Config,
) -> Result<i32> {
    match action {
        DirectoryAction::Publish {
            control,
            identity,
            name,
            organization,
        } => {
            let store = crate::identity::store::IdentityStore::default_location()?;
            let local = store.load(&identity)?;
            let mut entry =
                crate::identity::directory::FederatedEntry::new(local.public.clone(), organization);
            if let Some(name) = name {
                entry.name = name;
            }
            let client = crate::control::ControlClient::new(&control)?.with_config_token(config);
            let answer = client.directory_publish(&entry)?;
            let description = serde_json::json!({
                "name": entry.name,
                "identifier": entry.identifier,
                "fingerprint": entry.fingerprint,
                "published": true,
                "answer": answer,
            });
            crate::cli::output(json, &description, |value| {
                println!(
                    "published       : {}",
                    value["name"].as_str().unwrap_or("-")
                );
                println!(
                    "identifier      : {}",
                    value["identifier"].as_str().unwrap_or("-")
                );
                println!(
                    "fingerprint     : {}",
                    value["fingerprint"].as_str().unwrap_or("-")
                );
                println!("the name is now resolvable by the members of the directory");
            });
            Ok(0)
        }
        DirectoryAction::Lookup {
            control,
            name,
            add,
            identity,
        } => {
            let client = crate::control::ControlClient::new(&control)?.with_config_token(config);
            let answer = client.directory_lookup(&name)?;
            let entry = crate::identity::directory::FederatedEntry::from_value(&answer)?;
            if add {
                let store = crate::identity::store::IdentityStore::default_location()?;
                // The local identity must exist: the contact book is the
                // one of that identity.
                store.load(&identity)?;
                store.add_certified_contact(
                    entry.public.clone(),
                    None,
                    entry.organization.clone(),
                )?;
            }
            let description = serde_json::json!({
                "name": entry.name,
                "identifier": entry.identifier,
                "fingerprint": entry.fingerprint,
                "organization": entry.organization,
                "added": add,
                "public": entry.public,
            });
            crate::cli::output(json, &description, |value| {
                println!(
                    "name            : {}",
                    value["name"].as_str().unwrap_or("-")
                );
                println!(
                    "identifier      : {}",
                    value["identifier"].as_str().unwrap_or("-")
                );
                println!(
                    "fingerprint     : {}",
                    value["fingerprint"].as_str().unwrap_or("-")
                );
                if let Some(organization) = value["organization"].as_str() {
                    println!("organization   : {organization}");
                }
                if value["added"].as_bool().unwrap_or(false) {
                    println!("the contact was added to the contact book");
                } else {
                    println!("compare the safety numbers before you trust this identity");
                }
            });
            Ok(0)
        }
        DirectoryAction::List { control } => {
            let client = crate::control::ControlClient::new(&control)?.with_config_token(config);
            let answer = client.directory_list()?;
            let entries = answer
                .get("identities")
                .and_then(|value| value.as_array())
                .cloned()
                .unwrap_or_default();
            let description: Vec<serde_json::Value> = entries
                .iter()
                .map(|entry| {
                    serde_json::json!({
                        "name": entry.get("name").cloned().unwrap_or_default(),
                        "identifier": entry.get("identifier").cloned().unwrap_or_default(),
                        "fingerprint": entry.get("fingerprint").cloned().unwrap_or_default(),
                        "organization": entry.get("organization").cloned().unwrap_or_default(),
                    })
                })
                .collect();
            crate::cli::output(json, &description, |values| {
                if values.is_empty() {
                    println!("the directory is empty");
                    return;
                }
                for value in values {
                    println!(
                        "{:<24} {:<32} {}",
                        value["name"].as_str().unwrap_or("-"),
                        value["identifier"].as_str().unwrap_or("-"),
                        value["fingerprint"].as_str().unwrap_or("-")
                    );
                }
            });
            Ok(0)
        }
    }
}

/// The description of a contact, for the JSON output.
#[derive(Debug, Serialize)]
pub struct ContactDescription {
    /// The display name of the contact.
    pub name: String,
    /// The full identifier of the contact.
    pub identifier: String,
    /// The fingerprint of the contact.
    pub fingerprint: String,
    /// The local aliases of the contact.
    pub aliases: Vec<String>,
    /// Whether the contact was verified out of band.
    pub verified: bool,
    /// The organisation that certified the name of the contact.
    pub certified_by: Option<String>,
    /// When the contact was added.
    pub added_at: u64,
}

/// Describe the contacts of a book.
fn contacts_description(contacts: &[&crate::identity::Contact]) -> Vec<ContactDescription> {
    contacts
        .iter()
        .map(|contact| ContactDescription {
            name: contact.public.name.clone(),
            identifier: contact.public.identifier(),
            fingerprint: contact.public.fingerprint(),
            aliases: contact.aliases.clone(),
            verified: contact.verified,
            certified_by: contact.certified_by.clone(),
            added_at: contact.added_at,
        })
        .collect()
}

/// Describe an identity.
fn describe(public: &crate::identity::IdentityPublic) -> IdentityDescription {
    IdentityDescription {
        name: public.name.clone(),
        identifier: public.identifier(),
        fingerprint: public.fingerprint(),
        ed25519: hex::encode(public.ed25519),
        x25519: hex::encode(public.x25519),
        mlkem: hex::encode(&public.mlkem),
    }
}

/// Read a passphrase from the terminal.
fn read_passphrase() -> Result<String> {
    use std::io::Write;
    eprint!("passphrase: ");
    std::io::stderr().flush().ok();
    let mut passphrase = String::new();
    std::io::stdin()
        .read_line(&mut passphrase)
        .map_err(|e| Error::io("cannot read the passphrase", e))?;
    Ok(passphrase.trim_end_matches(['\r', '\n']).to_string())
}
