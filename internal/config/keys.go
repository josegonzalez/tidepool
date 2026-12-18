package config

import "regexp"

// Keys (PRD §8.7.3). By default the keys in <data_dir>/keys are plain
// files; keys.kms wraps them with an external key management service.
// The server reaches the service with the credentials its environment
// gives it, so nothing here is a secret.

// KMS providers.
const (
	KMSAWS   = "aws"
	KMSGCP   = "gcp"
	KMSAzure = "azure"
	KMSVault = "vault"
)

// KMSProviders lists the KMS providers; "" keeps the key files plain.
var KMSProviders = []string{"", KMSAWS, KMSGCP, KMSAzure, KMSVault}

// DefaultVaultMount is keys.kms.vault.mount when it isn't set: Vault's
// usual mount of the transit secrets engine.
const DefaultVaultMount = "transit"

// Keys holds how the keys in <data_dir>/keys are kept.
type Keys struct {
	// KMS wraps the keys with an external KMS. It needs a restart to
	// change, since the keys are unwrapped at startup (§7.25.2).
	KMS KMS `yaml:"kms" restart:"true"`
	// Rotation holds when each step of a key rotation is allowed
	// (§8.7.4).
	Rotation Rotation `yaml:"rotation"`
}

// KMS names the external key management service and the key in it that
// wraps the keys. Provider is empty when the key files are plain.
type KMS struct {
	Provider string      `yaml:"provider"`
	AWS      KMSAWSKey   `yaml:"aws"`
	GCP      KMSGCPKey   `yaml:"gcp"`
	Azure    KMSAzureKey `yaml:"azure"`
	Vault    KMSVaultKey `yaml:"vault"`
}

// KMSAWSKey is an AWS KMS key.
type KMSAWSKey struct {
	// KeyID is the key's id, ARN or alias.
	KeyID string `yaml:"key_id"`
	// Region is the key's region; empty takes the environment's, or the
	// one an ARN names.
	Region string `yaml:"region"`
}

// KMSGCPKey is a GCP Cloud KMS key.
type KMSGCPKey struct {
	// KeyName is the key's resource name,
	// projects/.../locations/.../keyRings/.../cryptoKeys/....
	KeyName string `yaml:"key_name"`
}

// KMSAzureKey is an Azure Key Vault key.
type KMSAzureKey struct {
	VaultURL string `yaml:"vault_url" secret:"url"`
	KeyName  string `yaml:"key_name"`
}

// KMSVaultKey is a Vault Transit key.
type KMSVaultKey struct {
	Address string `yaml:"address" secret:"url"`
	// Mount is where the transit secrets engine is mounted.
	Mount   string `yaml:"mount"`
	KeyName string `yaml:"key_name"`
}

var gcpKeyNameRE = regexp.MustCompile(`^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+$`)

func (k Keys) validate(ch *checker) {
	k.Rotation.validate(ch)
	m := k.KMS
	ch.oneOf("keys.kms.provider", m.Provider, KMSProviders...)
	switch m.Provider {
	case KMSAWS:
		ch.required("keys.kms.aws.key_id", m.AWS.KeyID)
	case KMSGCP:
		if !gcpKeyNameRE.MatchString(m.GCP.KeyName) {
			ch.add("keys.kms.gcp.key_name", "must be projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>; got %q", m.GCP.KeyName)
		}
	case KMSAzure:
		kmsURL(ch, "keys.kms.azure.vault_url", m.Azure.VaultURL)
		ch.required("keys.kms.azure.key_name", m.Azure.KeyName)
	case KMSVault:
		kmsURL(ch, "keys.kms.vault.address", m.Vault.Address)
		ch.required("keys.kms.vault.mount", m.Vault.Mount)
		ch.required("keys.kms.vault.key_name", m.Vault.KeyName)
	}
}

// kmsURL checks a KMS service's address: a plain http or https URL. The
// value is left out of the error, as other URLs' are.
func kmsURL(ch *checker, key, s string) {
	if !validHTTPURL(s) {
		ch.add(key, `must be an http or https URL with a host and no user, query, fragment or "@" in its path`)
	}
}
