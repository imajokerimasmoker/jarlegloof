package main

import (
	"flag"
	"fmt"
	"io/ioutil"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"dkim2-milter/dkim2"
	"github.com/emersion/go-milter"
)

func main() {
	var (
		mode         = flag.String("mode", "both", "Milter mode: 'sign', 'verify', or 'both'")
		domain       = flag.String("d", "", "Signing domain")
		selector     = flag.String("s", "", "Selector name")
		keyPath      = flag.String("k", "", "Path to private key file (PEM-formatted)")
		listenAddr   = flag.String("l", "unix:///tmp/dkim2-milter.sock", "Listen address (e.g. unix:///path/to/socket or tcp://127.0.0.1:8891)")
		genKeyAlg    = flag.String("genkey", "", "Generate a key pair of specified algorithm ('rsa-sha256', 'ed25519-sha256', 'mldsa44', 'mldsa65', 'mldsa87') and exit")
		outPrivPath  = flag.String("out-priv", "dkim2_priv.pem", "Output path for the generated private key")
		outPubPath   = flag.String("out-pub", "dkim2_pub.txt", "Output path for the generated public key DNS record")
	)

	flag.Parse()

	// Key generation mode
	if *genKeyAlg != "" {
		fmt.Printf("Generating %s key pair...\n", *genKeyAlg)
		privPEM, txtRecord, err := dkim2.GenerateKeyPair(*genKeyAlg)
		if err != nil {
			log.Fatalf("Failed to generate key pair: %v", err)
		}

		err = ioutil.WriteFile(*outPrivPath, privPEM, 0600)
		if err != nil {
			log.Fatalf("Failed to write private key: %v", err)
		}
		fmt.Printf("Private key written to %s\n", *outPrivPath)

		err = ioutil.WriteFile(*outPubPath, []byte(txtRecord+"\n"), 0644)
		if err != nil {
			log.Fatalf("Failed to write public key record: %v", err)
		}
		fmt.Printf("DNS TXT Record content written to %s\n", *outPubPath)
		fmt.Printf("Suggested TXT record:\n%s._domainkey.%s. IN TXT \"%s\"\n", "selector", "yourdomain.com", txtRecord)
		return
	}

	// Normal Milter daemon mode
	config := &dkim2.MilterConfig{
		Mode:     *mode,
		Domain:   *domain,
		Selector: *selector,
	}

	if *mode == "sign" || *mode == "both" {
		if *keyPath == "" {
			log.Fatalf("Private key path (-k) is required in '%s' mode", *mode)
		}
		if *domain == "" {
			log.Fatalf("Signing domain (-d) is required in '%s' mode", *mode)
		}
		if *selector == "" {
			log.Fatalf("Selector name (-s) is required in '%s' mode", *mode)
		}

		pemBytes, err := ioutil.ReadFile(*keyPath)
		if err != nil {
			log.Fatalf("Failed to read private key: %v", err)
		}

		signer, err := dkim2.ParsePrivateKey(pemBytes)
		if err != nil {
			log.Fatalf("Failed to parse private key: %v", err)
		}

		config.PrivateKey = signer
		log.Printf("Loaded private key with algorithm: %s", signer.Algorithm())
	}

	proto := "unix"
	addr := *listenAddr
	if strings.HasPrefix(*listenAddr, "unix://") {
		proto = "unix"
		addr = strings.TrimPrefix(*listenAddr, "unix://")
	} else if strings.HasPrefix(*listenAddr, "tcp://") {
		proto = "tcp"
		addr = strings.TrimPrefix(*listenAddr, "tcp://")
	}

	if proto == "unix" {
		_ = os.Remove(addr)
	}

	listener, err := net.Listen(proto, addr)
	if err != nil {
		log.Fatalf("Failed to listen on %s: %v", *listenAddr, err)
	}
	defer listener.Close()

	if proto == "unix" {
		_ = os.Chmod(addr, 0777)
	}

	log.Printf("Starting DKIM2 Post-Quantum Milter on %s (Mode: %s)", *listenAddr, *mode)

	// Since NewServer is not a func, we instantiate milter.Server directly!
	server := &milter.Server{
		NewMilter: func() milter.Milter {
			return dkim2.NewMilter(config)
		},
		Actions:  milter.OptAddHeader, // Tell MTA we will add/modify headers
		Protocol: 0,
	}

	// Handle graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigChan
		log.Printf("Received signal %v, shutting down...", sig)
		_ = server.Close()
		if proto == "unix" {
			_ = os.Remove(addr)
		}
		os.Exit(0)
	}()

	if err := server.Serve(listener); err != nil && err != milter.ErrServerClosed {
		log.Fatalf("Milter server error: %v", err)
	}
}
