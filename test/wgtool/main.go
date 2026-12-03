// Command wgtool is a test helper that stands in for wg(8) in the
// integration test, so the test needs nothing but iproute2.
//
//	wgtool genkey                        print "<private> <public>"
//	wgtool genpsk                        print a preshared key
//	wgtool setup <if> <private> <port> <peer-public> <psk-file> <endpoint> <allowed-ip>
//	wgtool setpsk <if> <peer-public> <psk-file>
//	wgtool pskhash <if> <peer-public>    print a hash of the kernel's preshared key
package main

import (
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "wgtool:", err)
		os.Exit(1)
	}
}

func readKey(path string) (wgtypes.Key, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return wgtypes.Key{}, err
	}
	return wgtypes.ParseKey(strings.TrimSpace(string(b)))
}

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("missing command")
	}
	switch args[0] {
	case "genkey":
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return err
		}
		fmt.Println(k.String(), k.PublicKey().String())
		return nil
	case "genpsk":
		k, err := wgtypes.GenerateKey()
		if err != nil {
			return err
		}
		fmt.Println(k.String())
		return nil
	}

	ctl, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer func() { _ = ctl.Close() }()

	switch {
	case args[0] == "setup" && len(args) == 8:
		priv, err := wgtypes.ParseKey(args[2])
		if err != nil {
			return err
		}
		port, err := strconv.Atoi(args[3])
		if err != nil {
			return err
		}
		peer, err := wgtypes.ParseKey(args[4])
		if err != nil {
			return err
		}
		psk, err := readKey(args[5])
		if err != nil {
			return err
		}
		endpoint, err := net.ResolveUDPAddr("udp", args[6])
		if err != nil {
			return err
		}
		_, allowed, err := net.ParseCIDR(args[7])
		if err != nil {
			return err
		}
		return ctl.ConfigureDevice(args[1], wgtypes.Config{
			PrivateKey: &priv,
			ListenPort: &port,
			Peers: []wgtypes.PeerConfig{{
				PublicKey:    peer,
				PresharedKey: &psk,
				Endpoint:     endpoint,
				AllowedIPs:   []net.IPNet{*allowed},
			}},
		})
	case args[0] == "setpsk" && len(args) == 4:
		peer, err := wgtypes.ParseKey(args[2])
		if err != nil {
			return err
		}
		psk, err := readKey(args[3])
		if err != nil {
			return err
		}
		return ctl.ConfigureDevice(args[1], wgtypes.Config{Peers: []wgtypes.PeerConfig{{
			PublicKey: peer, UpdateOnly: true, PresharedKey: &psk,
		}}})
	case args[0] == "pskhash" && len(args) == 3:
		dev, err := ctl.Device(args[1])
		if err != nil {
			return err
		}
		for _, p := range dev.Peers {
			if p.PublicKey.String() == args[2] {
				fmt.Printf("%x\n", sha256.Sum256(p.PresharedKey[:]))
				return nil
			}
		}
		return fmt.Errorf("no such peer")
	}
	return fmt.Errorf("bad arguments")
}
