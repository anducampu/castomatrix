// A link for one listener of a private mount. Prints it: go run . u123
package main

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// userID: who is logged in on your website. Never take it from the request.
// Call this when the page or the player asks for a link, not in advance: it can be opened for 10 minutes.
func streamURL(userID string) (string, error) {
	// The private key from `castomatrix keygen`. Keep it out of the folder that your website serves.
	pem, err := os.ReadFile(os.Getenv("CMX_KEY_FILE"))
	if err != nil {
		return "", err
	}
	key, err := jwt.ParseEdPrivateKeyFromPEM(pem)
	if err != nil {
		return "", err
	}
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
		"aud":    os.Getenv("CMX_AUDIENCE"), // [listener_tokens] audience
		"sub":    userID,                    // your ID of the user; no name or email address
		"mounts": os.Getenv("CMX_MOUNT"),
		"iat":    time.Now().Unix(),
		"exp":    time.Now().Add(10 * time.Minute).Unix(), // at most [listener_tokens] max_ttl
	})
	token.Header["kid"] = os.Getenv("CMX_KEY_ID")
	signed, err := token.SignedString(key)
	return os.Getenv("CMX_SERVER") + os.Getenv("CMX_MOUNT") + "?token=" + signed, err
}

func main() {
	link, err := streamURL(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(link)
}
