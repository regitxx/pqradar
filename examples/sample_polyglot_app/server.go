package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
)

func buildServerTLS() *tls.Config {
	// Comment mentioning TLSv1.0 and RSA should be ignored
	fmt.Println("Starting TLS server with RSA / ECDSA check")
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
}

func generateLegacyKeys() (*rsa.PrivateKey, *ecdsa.PrivateKey, error) {
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	e, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return r, e, err
}
