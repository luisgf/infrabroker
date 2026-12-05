package main

// envelope.go implements `broker-ctl envelope pubkey`, the offline half of a
// sealed-exec envelope-key rotation and of the v1 → v2 migration (#867).
//
// The signer logs the public key of the seed it is CURRENTLY using, which is
// enough to pin a host initially but not enough to rotate: a no-downtime
// rotation has to pin the INCOMING key on every host BEFORE the signer switches
// to it (docs/OPERATIONS.md § 2.2), and until that switch nothing has ever
// printed it. This derives it straight from the seed file, so the runbook's
// step 2 is executable. With --mldsa-seed it prints the v2 pinned PAIR line
// instead, for the same reason: the pair must be on every host before any host
// is switched to envelope_version 2.

import (
	"crypto/ed25519"
	"flag"
	"fmt"
	"os"

	"github.com/luisgf/infrabroker/internal/pqsig"
	"github.com/luisgf/infrabroker/internal/sealed"
)

func cmdEnvelope(args []string) {
	if len(args) == 0 {
		usageEnvelope()
		os.Exit(2)
	}
	switch args[0] {
	case "pubkey":
		cmdEnvelopePubkey(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown envelope subcommand: %q\n", args[0])
		usageEnvelope()
		os.Exit(1)
	}
}

func usageEnvelope() {
	fmt.Fprintln(os.Stderr, `Usage: broker-ctl envelope pubkey --seed <file> [--mldsa-seed <file>]

Print the sealed-exec envelope PUBLIC key for a seed file, in the one-line
form pinned at /etc/infrabroker/envelope.pub on a sealed host:

  --seed only            the v1 key: one base64 line (Ed25519)
  --seed + --mldsa-seed  the v2 pair: "mldsa44-ed25519 <base64>" (Ed25519 and
                         ML-DSA-44 together; envelope_key + envelope_mldsa_key)

Offline: reads only the seed files, contacts nothing. Use it to learn the
INCOMING key during a rotation, or the pair before a v2 migration, before the
signer is switched to it:

    umask 077 && head -c 32 /dev/urandom > envelope-new.seed
    broker-ctl envelope pubkey --seed envelope-new.seed
    # pin that value on every sealed host with:
    #   install-shim.sh --accounts <acct> --add-pubkey -`)
}

func cmdEnvelopePubkey(args []string) {
	fs := flag.NewFlagSet("envelope pubkey", flag.ExitOnError)
	seed := fs.String("seed", "", "path to the 32-byte Ed25519 envelope seed (signer.json envelope_key)")
	mlSeed := fs.String("mldsa-seed", "", "path to the 32-byte ML-DSA-44 envelope seed (signer.json envelope_mldsa_key); prints the v2 pair")
	fs.Usage = usageEnvelope
	must(fs.Parse(args))
	if *seed == "" {
		usageEnvelope()
		os.Exit(2)
	}
	line, err := envelopePubkeyLine(*seed, *mlSeed)
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Println(line)
}

// envelopePubkeyLine derives the pinned-file line for the given seed file(s):
// the v1 key, or — with an ML-DSA seed — the v2 pair.
func envelopePubkeyLine(seedPath, mlSeedPath string) (string, error) {
	raw, err := os.ReadFile(seedPath)
	if err != nil {
		return "", fmt.Errorf("reading seed: %w", err)
	}
	key, err := sealed.KeyFromSeed(raw)
	if err != nil {
		return "", err
	}
	pub := key.Public().(ed25519.PublicKey)
	if mlSeedPath == "" {
		return sealed.PublicKeyString(pub), nil
	}
	mlRaw, err := os.ReadFile(mlSeedPath)
	if err != nil {
		return "", fmt.Errorf("reading ML-DSA seed: %w", err)
	}
	ml, err := pqsig.KeyFromSeed(mlRaw)
	if err != nil {
		return "", err
	}
	return sealed.PairString(pub, ml.PublicKey()), nil
}
