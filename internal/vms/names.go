package vms

import (
	"crypto/rand"
	"encoding/hex"
	"math/big"
)

// The words generated names are made of (§7.1.2): an adjective and an
// animal, such as brave-otter.
var (
	adjectives = []string{"amber", "bold", "brave", "bright", "calm", "clever", "cosy", "crisp", "daring", "deft",
		"eager", "fair", "fleet", "gentle", "glad", "golden", "grand", "happy", "hardy", "jolly", "keen", "kind",
		"lively", "lucky", "merry", "mighty", "misty", "noble", "nimble", "proud", "quick", "quiet", "rapid",
		"sharp", "shy", "silent", "sleek", "smart", "snowy", "spry", "steady", "sunny", "swift", "tidy", "vivid",
		"warm", "wise", "witty", "young", "zesty"}
	animals = []string{"badger", "bat", "bear", "beaver", "bison", "crane", "crow", "deer", "dingo", "dolphin",
		"eagle", "egret", "falcon", "ferret", "finch", "fox", "gecko", "goose", "hare", "hawk", "heron", "ibis",
		"jackal", "koala", "lark", "lemur", "lion", "lynx", "marten", "mink", "moose", "newt", "orca", "otter",
		"owl", "panda", "puffin", "quail", "raven", "robin", "seal", "shrew", "sloth", "swan", "tapir", "tern",
		"tiger", "toad", "wolf", "wren"}
)

func pick(words []string) string {
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(words))))
	return words[n.Int64()]
}

// generateName returns an adjective and an animal, and after tries
// attempts that were taken, adds a random suffix.
func generateName(tries int) string {
	name := pick(adjectives) + "-" + pick(animals)
	if tries >= nameTries {
		b := make([]byte, 2)
		_, _ = rand.Read(b)
		name += "-" + hex.EncodeToString(b)
	}
	return name
}

// nameTries is how many plain names are tried before a suffix is added.
const nameTries = 10
