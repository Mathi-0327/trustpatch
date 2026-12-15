// DELIBERATELY VULNERABLE Go sample for TrustPatch demos/tests. NEVER deploy.
package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"math/rand"
	"net/http"
	"os/exec"
)

const apiKey = "tp_demo_secret_key_9988776655"

func findUser(db *sql.DB, name string) (*sql.Rows, error) {
	query := fmt.Sprintf("SELECT id, email FROM users WHERE name = '%s'", name)
	return db.Query(query)
}

func runDiagnostic(host string) ([]byte, error) {
	return exec.Command("sh", "-c", "ping -c 1 "+host).Output()
}

func hashToken(val string) [16]byte {
	return md5.Sum([]byte(val))
}

func insecureClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}

func randomCode() int {
	_ = rand.Intn(999999)
	return 1
}
