// Takes the webhooks of Castomatrix, and checks that they come from your server. Needs no library.
//
//	CMX_WEBHOOK_SECRET=… PORT=9000 go run .
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"sync"
	"time"
)

var header = regexp.MustCompile(`^t=([0-9]{1,12}),v1=([0-9a-f]{64})$`)

// body: the bytes as they came, not JSON that was read and written again.
func isSigned(signature string, body, secret []byte) bool {
	parts := header.FindStringSubmatch(signature)
	if parts == nil {
		return false
	}
	// Older than 5 minutes: somebody may be sending again what they have seen.
	sent, _ := strconv.ParseInt(parts[1], 10, 64)
	if age := time.Now().Unix() - sent; age > 300 || age < -300 {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(parts[1] + "."))
	mac.Write(body)
	given, _ := hex.DecodeString(parts[2])
	return hmac.Equal(mac.Sum(nil), given)
}

type event struct {
	ID    string `json:"id"`
	Event string `json:"event"`
	Data  struct {
		Mount string `json:"mount"`
		Title string `json:"title"`
	} `json:"data"`
}

// The same event can come twice, with the same id. In your website, a unique column in the database does this.
var (
	lock  sync.Mutex
	seen  = map[string]bool{}
	order []string
)

func handle(e event) {
	lock.Lock()
	defer lock.Unlock()
	if seen[e.ID] {
		return
	}
	seen[e.ID] = true
	if order = append(order, e.ID); len(order) > 10_000 {
		delete(seen, order[0])
		order = order[1:]
	}
	// Yours: keep the title, write to the database, … Ignore events that you don't know.
	fmt.Println(e.Event, e.Data.Mount, e.Data.Title)
}

func main() {
	secret := []byte(os.Getenv("CMX_WEBHOOK_SECRET"))
	if len(secret) < 32 {
		log.Fatal("CMX_WEBHOOK_SECRET: the same secret as on the server, 32 characters or more")
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "9000"
	}
	receive := func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2_000_000))
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if !isSigned(r.Header.Get("Castomatrix-Signature"), body, secret) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var all struct {
			Events []event `json:"events"`
		}
		if err := json.Unmarshal(body, &all); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, e := range all.Events {
			handle(e)
		}
		w.WriteHeader(http.StatusNoContent) // Within 10 seconds. Anything but 2xx, and they come again.
	}
	server := http.Server{Addr: "127.0.0.1:" + port, Handler: http.HandlerFunc(receive), ReadTimeout: 10 * time.Second}
	log.Fatal(server.ListenAndServe())
}
