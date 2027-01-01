package auth_test

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/ArtefactoO/platform-kit/auth"
)

func ExampleLocalLogin() {
	// Provision once and store the PHC string securely. This example uses a
	// generated password and an in-memory implementation of auth.SessionStore.
	password := rand.Text()
	hash, err := auth.HashLocalPassword(password)
	if err != nil {
		panic(err)
	}
	sessions, err := auth.NewSessions(newStore(), time.Hour)
	if err != nil {
		panic(err)
	}
	const origin = "https://app.example"
	login, err := auth.NewLocalLogin(sessions, origin, "backup-admin", hash)
	if err != nil {
		panic(err)
	}
	guard, err := auth.NewAuthenticator(sessions, nil, origin)
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("POST /local-login", login)
	mux.Handle("GET /admin", guard.Require(func(_ *http.Request, actor auth.Actor) (bool, error) {
		return login.IsAdmin(actor), nil
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "Admin access granted")
	})))

	body, err := json.Marshal(map[string]string{"username": "backup-admin", "password": password})
	if err != nil {
		panic(err)
	}
	signIn := httptest.NewRequest(http.MethodPost, origin+"/local-login", bytes.NewReader(body))
	signIn.Header.Set("Origin", origin)
	signIn.Header.Set("Content-Type", "application/json")
	result := httptest.NewRecorder()
	mux.ServeHTTP(result, signIn)
	fmt.Println(result.Code)

	admin := httptest.NewRequest(http.MethodGet, origin+"/admin", nil)
	for _, cookie := range result.Result().Cookies() {
		admin.AddCookie(cookie)
	}
	result = httptest.NewRecorder()
	mux.ServeHTTP(result, admin)
	fmt.Print(result.Body.String())

	// Output:
	// 204
	// Admin access granted
}
