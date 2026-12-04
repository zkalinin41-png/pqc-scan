package repo

import (
	"regexp"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
)

// Rule is a single-line pattern for quantum-vulnerable crypto usage.
type Rule struct {
	ID        string
	Langs     []string // file "languages" from langOf; empty = any text file
	Pattern   *regexp.Regexp
	Algorithm string
	Usage     string // kex (key exchange / encryption), sig, keygen, lib, config
	Severity  model.Severity
	Title     string
	Fix       string
	FixKey    string
	// Unless, if set, suppresses a match when it also matches this line
	// (e.g. a curve list that already includes ML-KEM).
	Unless *regexp.Regexp
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(s) }

const (
	fixKEX = "Move key establishment to a hybrid ML-KEM scheme: TLS 1.3 with X25519MLKEM768 for transport, " +
		"or HPKE / X-Wing (X25519+ML-KEM-768) for encrypting data at rest or in messages. " +
		"Libraries: Go crypto/mlkem (1.24+), OpenSSL 3.5+, BoringSSL/AWS-LC, pyca/cryptography 48+, Node.js 24.7+ crypto.encapsulate, " +
		"Java 24+ (JEP 496), Bouncy Castle 1.79+, liboqs."
	fixRSAEnc = "Replace RSA-OAEP / PKCS#1 v1.5 encryption with an ML-KEM-768 hybrid (HPKE or X-Wing), " +
		"and re-encrypt stored data whose confidentiality must outlive ~2030."
	fixSig = "Plan the move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Signatures are less urgent than key exchange " +
		"(no harvest-now risk) but long-lived roots, firmware and document signing keys should migrate first. " +
		"Hide the algorithm behind one interface now so the swap is a config change."
	fixKeygen = "New keys created today with this algorithm will still be in use when quantum attacks matter. " +
		"Make the algorithm configurable and default to a hybrid or PQ option where the protocol allows it."
)

var langCode = []string{"go", "py", "js", "java", "cs", "rs", "c", "rb", "php", "swift", "kt"}

// Rules is the code and config ruleset.
var Rules = []Rule{
	// ---------------- Go ----------------
	{ID: "go-rsa-encrypt", Langs: []string{"go"}, Pattern: re(`\brsa\.(EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15)\(`),
		Algorithm: "RSA", Usage: "kex", Severity: model.High, Title: "RSA encryption", Fix: fixRSAEnc, FixKey: "code-rsa-encrypt"},
	{ID: "go-rsa-keygen", Langs: []string{"go"}, Pattern: re(`\brsa\.GenerateKey\(`),
		Algorithm: "RSA", Usage: "keygen", Severity: model.Medium, Title: "RSA key generation", Fix: fixKeygen, FixKey: "code-keygen"},
	{ID: "go-rsa-sign", Langs: []string{"go"}, Pattern: re(`\brsa\.(SignPSS|SignPKCS1v15|VerifyPSS|VerifyPKCS1v15)\(`),
		Algorithm: "RSA", Usage: "sig", Severity: model.Low, Title: "RSA signatures", Fix: fixSig, FixKey: "code-sig"},
	{ID: "go-ecdsa", Langs: []string{"go"}, Pattern: re(`\becdsa\.(GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\(`),
		Algorithm: "ECDSA", Usage: "sig", Severity: model.Low, Title: "ECDSA signatures", Fix: fixSig, FixKey: "code-sig"},
	{ID: "go-ed25519", Langs: []string{"go"}, Pattern: re(`\bed25519\.(GenerateKey|Sign|NewKeyFromSeed)\(`),
		Algorithm: "EdDSA", Usage: "sig", Severity: model.Low, Title: "Ed25519 signatures", Fix: fixSig, FixKey: "code-sig"},
	{ID: "go-ecdh", Langs: []string{"go"}, Pattern: re(`\becdh\.(P256|P384|P521|X25519)\(\)|\bcurve25519\.(X25519|ScalarMult)\(|elliptic\.(P224|P256|P384|P521)\(\)\.ScalarMult`),
		Algorithm: "ECDH", Usage: "kex", Severity: model.High, Title: "Classical ECDH key agreement", Fix: fixKEX, FixKey: "code-kex"},
	{ID: "go-dsa", Langs: []string{"go"}, Pattern: re(`^\s*(import\s+)?(\w+\s+)?"crypto/dsa"\s*\)?\s*$`),
		Algorithm: "DSA", Usage: "sig", Severity: model.Medium, Title: "DSA (deprecated even classically)", Fix: "DSA is withdrawn (FIPS 186-5). Replace with Ed25519 now and ML-DSA later.", FixKey: "code-dsa"},
	{ID: "go-tls-curves-pinned", Langs: []string{"go"}, Pattern: re(`CurvePreferences\s*:?=?\s*\[\]tls\.CurveID\{[^}]*tls\.(X25519|CurveP\d+)\b[^}]*\}`),
		Unless: re(`MLKEM`), Algorithm: "ECDH", Usage: "config", Severity: model.High,
		Title: "tls.Config pins classical curves (disables Go's default X25519MLKEM768)",
		Fix:   "Delete CurvePreferences to get Go's PQ defaults, or add tls.X25519MLKEM768 to the list (Go ignores the order; only presence matters).", FixKey: "config-tls-groups"},
	{ID: "go-godebug-mlkem-off", Langs: []string{"text", "yaml", "json", "conf", "tf"}, Pattern: re(`(?i)godebug.*\btls(mlkem|kyber)\s*=\s*0`), Algorithm: "ECDH", Usage: "config", Severity: model.High,
		Title: "GODEBUG turns off hybrid ML-KEM in Go's TLS stack",
		Fix:   "Remove tlsmlkem=0 from GODEBUG / go.mod godebug directives.", FixKey: "config-tls-groups"},

	// ---------------- Python ----------------
	{ID: "py-rsa-encrypt", Langs: []string{"py"}, Pattern: re(`\bpadding\.OAEP\(|\bPKCS1_OAEP\.new\(|\bPKCS1_v1_5\.new\(|\brsa\.encrypt\(`),
		Algorithm: "RSA", Usage: "kex", Severity: model.High, Title: "RSA encryption", Fix: fixRSAEnc, FixKey: "code-rsa-encrypt"},
	{ID: "py-rsa-keygen", Langs: []string{"py"}, Pattern: re(`\brsa\.generate_private_key\(|\bRSA\.generate\(|\brsa\.newkeys\(|\bRSAKey\.generate\(`),
		Algorithm: "RSA", Usage: "keygen", Severity: model.Medium, Title: "RSA key generation", Fix: fixKeygen, FixKey: "code-keygen"},
	{ID: "py-ec", Langs: []string{"py"}, Pattern: re(`\bec\.generate_private_key\(|\bECC\.generate\(|\bSigningKey\.generate\(|\bECDSAKey\.generate\(`),
		Algorithm: "ECDSA", Usage: "keygen", Severity: model.Medium, Title: "Elliptic-curve key generation", Fix: fixKeygen, FixKey: "code-keygen"},
	{ID: "py-ecdh", Langs: []string{"py"}, Pattern: re(`\bec\.ECDH\(\)|\bX25519PrivateKey\.generate\(|\bX448PrivateKey\.generate\(|\.exchange\(\s*ec\.ECDH`),
		Algorithm: "ECDH", Usage: "kex", Severity: model.High, Title: "Classical ECDH key agreement", Fix: fixKEX, FixKey: "code-kex"},
	{ID: "py-dh", Langs: []string{"py"}, Pattern: re(`\bdh\.generate_parameters\(|\bdh\.DHParameterNumbers\(`),
		Algorithm: "DH", Usage: "kex", Severity: model.High, Title: "Finite-field Diffie-Hellman", Fix: fixKEX, FixKey: "code-kex"},
	{ID: "py-dsa", Langs: []string{"py"}, Pattern: re(`\bdsa\.generate_private_key\(|\bDSA\.generate\(|\bDSSKey\b`),
		Algorithm: "DSA", Usage: "sig", Severity: model.Medium, Title: "DSA (deprecated even classically)", Fix: "DSA is withdrawn (FIPS 186-5). Replace with Ed25519 now and ML-DSA later.", FixKey: "code-dsa"},
	{ID: "py-sign", Langs: []string{"py"}, Pattern: re(`\bpadding\.PSS\(|\bpss\.new\(|\bDSS\.new\(|\bec\.ECDSA\(|\bpkcs1_15\.new\(`),
		Algorithm: "RSA/ECDSA", Usage: "sig", Severity: model.Low, Title: "RSA/ECDSA signatures", Fix: fixSig, FixKey: "code-sig"},
	{ID: "py-pycrypto", Langs: []string{"py"}, Pattern: re(`^\s*(from|import)\s+Crypto(\.|\s)`),
		Algorithm: "", Usage: "lib", Severity: model.Info, Title: "PyCryptodome / PyCrypto import (classical-only API)", Fix: "PyCryptodome has no ML-KEM/ML-DSA. Plan to move to pyca/cryptography 48+ or liboqs-python.", FixKey: "lib-classical-only"},

	// ---------------- JavaScript / TypeScript ----------------
	{ID: "js-rsa-encrypt", Langs: []string{"js"}, Pattern: re(`\b(publicEncrypt|privateDecrypt)\(|name:\s*['"]RSA-OAEP['"]|\bnew\s+(NodeRSA|JSEncrypt)\b`),
		Algorithm: "RSA", Usage: "kex", Severity: model.High, Title: "RSA encryption", Fix: fixRSAEnc, FixKey: "code-rsa-encrypt"},
	{ID: "js-keygen", Langs: []string{"js"}, Pattern: re(`generateKeyPair(Sync)?\(\s*['"](rsa|rsa-pss|ec|dsa|ed25519|ed448)['"]`),
		Algorithm: "RSA/ECDSA", Usage: "keygen", Severity: model.Medium, Title: "Classical key-pair generation", Fix: fixKeygen, FixKey: "code-keygen"},
	{ID: "js-ecdh", Langs: []string{"js"}, Pattern: re(`\bcreateECDH\(|\bcreateDiffieHellman(Group)?\(|generateKeyPair(Sync)?\(\s*['"](x25519|x448|dh)['"]|name:\s*['"](ECDH|X25519)['"]|\bdiffieHellman\(`),
		Algorithm: "ECDH", Usage: "kex", Severity: model.High, Title: "Classical (EC)DH key agreement", Fix: fixKEX, FixKey: "code-kex"},
	{ID: "js-webcrypto-sig", Langs: []string{"js"}, Pattern: re(`name:\s*['"](RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|Ed25519)['"]`),
		Algorithm: "RSA/ECDSA", Usage: "sig", Severity: model.Low, Title: "WebCrypto RSA/ECDSA signatures", Fix: fixSig, FixKey: "code-sig"},
	{ID: "js-libs", Langs: []string{"js"}, Pattern: re(`(require\(|from\s+)['"](node-rsa|jsencrypt|jsrsasign|elliptic|node-forge|eccrypto|secp256k1)['"]`),
		Algorithm: "RSA/ECDSA", Usage: "lib", Severity: model.Low, Title: "Classical-only crypto library imported", Fix: "These libraries have no PQ algorithms. Prefer node:crypto (Node 24.7+ has ML-KEM/ML-DSA) or @noble/post-quantum.", FixKey: "lib-classical-only"},
	{ID: "js-tls-ecdhcurve", Langs: []string{"js"}, Pattern: re(`ecdhCurve\s*:\s*['"][^'"]+['"]`), Unless: re(`(?i)mlkem|auto`),
		Algorithm: "ECDH", Usage: "config", Severity: model.High, Title: "Node TLS ecdhCurve pins classical groups",
		Fix: "Remove ecdhCurve (Node 24.5+ with OpenSSL 3.5 then offers X25519MLKEM768) or add X25519MLKEM768 first.", FixKey: "config-tls-groups"},

	// ---------------- JVM ----------------
	{ID: "jvm-keygen", Langs: []string{"java", "kt"}, Pattern: re(`KeyPairGenerator\.getInstance\(\s*"(RSA|EC|DSA|Ed25519|EdDSA|RSASSA-PSS)"`),
		Algorithm: "RSA/ECDSA", Usage: "keygen", Severity: model.Medium, Title: "Classical key-pair generation", Fix: fixKeygen, FixKey: "code-keygen"},
	{ID: "jvm-kex", Langs: []string{"java", "kt"}, Pattern: re(`KeyAgreement\.getInstance\(\s*"(ECDH|DH|DiffieHellman|XDH|X25519|X448)"|KeyPairGenerator\.getInstance\(\s*"(DH|DiffieHellman|XDH|X25519|X448)"`),
		Algorithm: "ECDH", Usage: "kex", Severity: model.High, Title: "Classical (EC)DH key agreement", Fix: fixKEX, FixKey: "code-kex"},
	{ID: "jvm-rsa-cipher", Langs: []string{"java", "kt"}, Pattern: re(`Cipher\.getInstance\(\s*"RSA`),
		Algorithm: "RSA", Usage: "kex", Severity: model.High, Title: "RSA encryption", Fix: fixRSAEnc, FixKey: "code-rsa-encrypt"},
	{ID: "jvm-sig", Langs: []string{"java", "kt"}, Pattern: re(`Signature\.getInstance\(\s*"\w*with(RSA|ECDSA|DSA|RSA/PSS)\w*"|Signature\.getInstance\(\s*"(Ed25519|EdDSA|RSASSA-PSS)"`),
		Algorithm: "RSA/ECDSA", Usage: "sig", Severity: model.Low, Title: "RSA/ECDSA signatures", Fix: fixSig, FixKey: "code-sig"},
	{ID: "jvm-jsse-groups", Pattern: re(`jdk\.tls\.namedGroups\s*[=:]`), Unless: re(`(?i)mlkem`),
		Algorithm: "ECDH", Usage: "config", Severity: model.Medium, Title: "jdk.tls.namedGroups restricts TLS groups to classical ones",
		Fix: "Include X25519MLKEM768 once your JDK supports it, or stop pinning named groups.", FixKey: "config-tls-groups"},

	// ---------------- .NET ----------------
	{ID: "cs-rsa", Langs: []string{"cs"}, Pattern: re(`\bRSA\.Create\(|\bnew\s+RSACryptoServiceProvider\(|\bnew\s+RSACng\(|\.Encrypt\([^)]*RSAEncryptionPadding`),
		Algorithm: "RSA", Usage: "keygen", Severity: model.Medium, Title: "RSA usage", Fix: fixKeygen, FixKey: "code-keygen"},
	{ID: "cs-ecdh", Langs: []string{"cs"}, Pattern: re(`\bECDiffieHellman(Cng)?\.Create\(|\bnew\s+ECDiffieHellmanCng\(`),
		Algorithm: "ECDH", Usage: "kex", Severity: model.High, Title: "Classical ECDH key agreement", Fix: fixKEX + " .NET 10 adds System.Security.Cryptography.MLKem.", FixKey: "code-kex"},
	{ID: "cs-ecdsa", Langs: []string{"cs"}, Pattern: re(`\bECDsa(Cng)?\.Create\(|\bDSA\.Create\(`),
		Algorithm: "ECDSA", Usage: "sig", Severity: model.Low, Title: "ECDSA/DSA signatures", Fix: fixSig, FixKey: "code-sig"},

	// ---------------- Rust ----------------
	{ID: "rs-rsa", Langs: []string{"rs"}, Pattern: re(`\buse\s+rsa::|\brsa::(RsaPrivateKey|RsaPublicKey|Oaep|Pkcs1v15Encrypt)`),
		Algorithm: "RSA", Usage: "keygen", Severity: model.Medium, Title: "RSA (rsa crate)", Fix: fixKeygen + " Note: the `rsa` crate has an unfixed timing side channel (RUSTSEC-2023-0071, Marvin).", FixKey: "code-keygen"},
	{ID: "rs-ecdh", Langs: []string{"rs"}, Pattern: re(`\bx25519_dalek::|\bagreement::(X25519|ECDH_P256|ECDH_P384)\b|\bp(256|384)::ecdh::`),
		Algorithm: "ECDH", Usage: "kex", Severity: model.High, Title: "Classical ECDH key agreement", Fix: fixKEX + " Rust: ml-kem or aws-lc-rs crates.", FixKey: "code-kex"},
	{ID: "rs-sig", Langs: []string{"rs"}, Pattern: re(`\bed25519_dalek::|\bsignature::(RSA_|ECDSA_|ED25519)|\bp(256|384)::ecdsa::|\bk256::ecdsa::`),
		Algorithm: "ECDSA/EdDSA", Usage: "sig", Severity: model.Low, Title: "RSA/ECDSA/Ed25519 signatures", Fix: fixSig, FixKey: "code-sig"},

	// ---------------- C / C++ (OpenSSL & friends) ----------------
	{ID: "c-rsa-encrypt", Langs: []string{"c"}, Pattern: re(`\bRSA_(public|private)_(encrypt|decrypt)\(|EVP_PKEY_encrypt\(`),
		Algorithm: "RSA", Usage: "kex", Severity: model.High, Title: "RSA encryption", Fix: fixRSAEnc, FixKey: "code-rsa-encrypt"},
	{ID: "c-keygen", Langs: []string{"c"}, Pattern: re(`\bRSA_generate_key(_ex)?\(|\bEC_KEY_generate_key\(|\bEVP_RSA_gen\(|\bEVP_EC_gen\(|\bDSA_generate_key\(|EVP_PKEY_CTX_new_id\(\s*EVP_PKEY_(RSA|EC)\b`),
		Algorithm: "RSA/ECDSA", Usage: "keygen", Severity: model.Medium, Title: "Classical key generation (OpenSSL)", Fix: fixKeygen, FixKey: "code-keygen"},
	{ID: "c-ecdh", Langs: []string{"c"}, Pattern: re(`\bECDH_compute_key\(|\bDH_compute_key\(|\bDH_generate_key\(|\bmbedtls_ecdh_|\bwc_ecc_shared_secret\(`),
		Algorithm: "ECDH", Usage: "kex", Severity: model.High, Title: "Classical (EC)DH key agreement", Fix: fixKEX, FixKey: "code-kex"},
	{ID: "c-tls-groups", Langs: []string{"c"}, Pattern: re(`SSL_(CTX_)?set1_(groups|curves)(_list)?\(`), Unless: re(`(?i)mlkem`),
		Algorithm: "ECDH", Usage: "config", Severity: model.High, Title: "OpenSSL group list set without a hybrid ML-KEM group",
		Fix: "Put X25519MLKEM768 first in the list (OpenSSL 3.5+), or stop overriding OpenSSL's PQ-first defaults.", FixKey: "config-tls-groups"},

	// ---------------- Ruby / PHP / Swift ----------------
	{ID: "rb-pkey", Langs: []string{"rb"}, Pattern: re(`OpenSSL::PKey::(RSA|EC|DH|DSA)\b`),
		Algorithm: "RSA/ECDSA", Usage: "keygen", Severity: model.Medium, Title: "Classical public-key crypto (Ruby OpenSSL)", Fix: fixKeygen, FixKey: "code-keygen"},
	{ID: "php-pkey", Langs: []string{"php"}, Pattern: re(`OPENSSL_KEYTYPE_(RSA|EC|DH|DSA)\b|\bopenssl_public_encrypt\(|phpseclib\d?\\Crypt\\(RSA|EC|DH)`),
		Algorithm: "RSA/ECDSA", Usage: "keygen", Severity: model.Medium, Title: "Classical public-key crypto (PHP)", Fix: fixKeygen, FixKey: "code-keygen"},
	{ID: "swift-kex", Langs: []string{"swift"}, Pattern: re(`\b(Curve25519|P256|P384|P521)\.KeyAgreement\b`),
		Algorithm: "ECDH", Usage: "kex", Severity: model.High, Title: "Classical ECDH key agreement (CryptoKit)", Fix: fixKEX + " CryptoKit (iOS 26/macOS 26) adds MLKEM768 and X-Wing.", FixKey: "code-kex"},
	{ID: "swift-rsa", Langs: []string{"swift"}, Pattern: re(`kSecAttrKeyTypeRSA|SecKeyCreateEncryptedData\(`),
		Algorithm: "RSA", Usage: "kex", Severity: model.High, Title: "RSA encryption (Security framework)", Fix: fixRSAEnc, FixKey: "code-rsa-encrypt"},

	// ---------------- JWT / JOSE (any code or config) ----------------
	{ID: "jwt-classical-alg", Pattern: re(`(?i)\b(alg|algorithm|algorithms|signing_?alg|jwt_?alg)["']?\s*[:=]\s*\[?\s*["'](RS|ES|PS)(256|384|512)["']`),
		Algorithm: "RSA/ECDSA", Usage: "sig", Severity: model.Low, Title: "JWT signed with RSA/ECDSA", Fix: "Fine for now; tokens are short-lived. Keep the alg configurable and watch for ML-DSA JOSE support (draft-ietf-cose-dilithium).", FixKey: "code-jwt"},

	// ---------------- Server / infra configs ----------------
	{ID: "nginx-curves", Langs: []string{"conf"}, Pattern: re(`^\s*ssl_ecdh_curve\s+[^;]+;`), Unless: re(`(?i)mlkem|\bauto\b`),
		Algorithm: "ECDH", Usage: "config", Severity: model.High, Title: "nginx ssl_ecdh_curve pins classical groups",
		Fix: "Use `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` with nginx built against OpenSSL 3.5+.", FixKey: "config-tls-groups"},
	{ID: "nginx-protocols", Langs: []string{"conf"}, Pattern: re(`^\s*ssl_protocols\s+[^;]+;`), Unless: re(`TLSv1\.3`),
		Algorithm: "", Usage: "config", Severity: model.High, Title: "nginx ssl_protocols excludes TLS 1.3",
		Fix: "Set `ssl_protocols TLSv1.2 TLSv1.3;` - hybrid PQ key exchange needs TLS 1.3.", FixKey: "tls-enable-13"},
	{ID: "apache-curves", Langs: []string{"conf"}, Pattern: re(`(?i)^\s*SSLOpenSSLConfCmd\s+(Curves|Groups)\s+\S+`), Unless: re(`(?i)mlkem`),
		Algorithm: "ECDH", Usage: "config", Severity: model.High, Title: "Apache pins classical TLS groups",
		Fix: "`SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1` (OpenSSL 3.5+).", FixKey: "config-tls-groups"},
	{ID: "haproxy-curves", Langs: []string{"conf", "cfg"}, Pattern: re(`(?i)\b(ssl-default-bind-curves|curves)\s+[A-Za-z0-9:_-]+`), Unless: re(`(?i)mlkem`),
		Algorithm: "ECDH", Usage: "config", Severity: model.High, Title: "HAProxy pins classical TLS curves",
		Fix: "Put X25519MLKEM768 first in ssl-default-bind-curves (HAProxy built with OpenSSL 3.5+ / AWS-LC).", FixKey: "config-tls-groups"},
	{ID: "envoy-curves", Langs: []string{"yaml"}, Pattern: re(`^\s*ecdh_curves\s*:`), Unless: re(`(?i)mlkem`),
		Algorithm: "ECDH", Usage: "config", Severity: model.Medium, Title: "Envoy/Istio ecdh_curves set (check it includes X25519MLKEM768)",
		Fix: "List X25519MLKEM768 first in ecdh_curves (Envoy 1.33+ with BoringSSL).", FixKey: "config-tls-groups"},
	{ID: "caddy-curves", Langs: []string{"caddy"}, Pattern: re(`^\s*curves\s+\S+`), Unless: re(`(?i)mlkem`),
		Algorithm: "ECDH", Usage: "config", Severity: model.High, Title: "Caddy `curves` overrides PQ-first defaults",
		Fix: "Delete the curves directive (Caddy's Go defaults include X25519MLKEM768) or add x25519mlkem768.", FixKey: "config-tls-groups"},
	{ID: "ssh-kex", Langs: []string{"sshconf"}, Pattern: re(`(?i)^\s*KexAlgorithms\s+\S+`), Unless: re(`(?i)mlkem768x25519|sntrup761x25519`),
		Algorithm: "ECDH", Usage: "config", Severity: model.High, Title: "SSH KexAlgorithms without a PQ hybrid",
		Fix: "Add mlkem768x25519-sha256 (OpenSSH 9.9+, default in 10.0) first, sntrup761x25519-sha512 as fallback.", FixKey: "config-ssh-kex"},
	{ID: "ssh-dss", Langs: []string{"sshconf"}, Pattern: re(`(?i)ssh-dss`),
		Algorithm: "DSA", Usage: "config", Severity: model.Medium, Title: "SSH DSA keys allowed", Fix: "Remove ssh-dss; it is removed from OpenSSH 10.", FixKey: "code-dsa"},
	{ID: "tf-tls-key", Langs: []string{"tf"}, Pattern: re(`(?i)^\s*algorithm\s*=\s*"(RSA|ECDSA)"`),
		Algorithm: "RSA/ECDSA", Usage: "keygen", Severity: model.Low, Title: "Terraform generates a classical key (tls_private_key)", Fix: fixKeygen, FixKey: "code-keygen"},
	{ID: "tf-kms-key", Langs: []string{"tf", "yaml", "json"}, Pattern: re(`(?i)(key_spec|customer_master_key_spec|KeySpec)["']?\s*[:=]\s*["']?(RSA_\d+|ECC_NIST_P\d+|ECC_SECG_P256K1|SM2)`),
		Algorithm: "RSA/ECDSA", Usage: "keygen", Severity: model.Medium, Title: "Cloud KMS asymmetric key with a classical spec",
		Fix: "AWS KMS supports ML_DSA_44/65/87 key specs for signing; use them for new signing keys. For encryption prefer symmetric KMS keys.", FixKey: "config-kms"},
	{ID: "certmanager-alg", Langs: []string{"yaml"}, Pattern: re(`^\s*algorithm\s*:\s*(RSA|ECDSA)\s*$`),
		Algorithm: "RSA/ECDSA", Usage: "sig", Severity: model.Info, Title: "cert-manager / k8s certificate uses a classical key", Fix: "Nothing to do until CAs issue PQ certificates; keep issuance automated.", FixKey: "cert-agility"},
	{ID: "openssl-cnf-groups", Langs: []string{"cnf"}, Pattern: re(`(?i)^\s*(Groups|Curves)\s*=\s*\S+`), Unless: re(`(?i)mlkem`),
		Algorithm: "ECDH", Usage: "config", Severity: model.High, Title: "openssl.cnf pins classical TLS groups",
		Fix: "Remove the override (OpenSSL 3.5 defaults are PQ-first) or put X25519MLKEM768 first.", FixKey: "config-tls-groups"},
}

var _ = langCode
