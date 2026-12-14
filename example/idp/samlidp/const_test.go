package samlidp

import (
	"regexp"
	"time"
)

const rsaSHA256SignatureMethod = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"

const expiryEntityID = "https://expiry.example.com/metadata"

const (
	beforeNow = "2015-12-01T01:54:08Z"
	atNow     = "2015-12-01T01:54:09Z"
	afterNow  = "2015-12-01T01:54:10Z"
	zeroTime  = "0001-01-01T00:00:00Z"
)

var adminRoutes = []struct{ method, path string }{
	{"GET", "/services/"},
	{"GET", "/services/x"},
	{"PUT", "/services/x"},
	{"POST", "/services/x"},
	{"DELETE", "/services/x"},
	{"GET", "/users/"},
	{"GET", "/users/x"},
	{"PUT", "/users/x"},
	{"DELETE", "/users/x"},
	{"GET", "/sessions/"},
	{"GET", "/sessions/x"},
	{"DELETE", "/sessions/x"},
	{"GET", "/shortcuts/"},
	{"GET", "/shortcuts/x"},
	{"PUT", "/shortcuts/x"},
	{"DELETE", "/shortcuts/x"},
}

var hardeningFormRE = regexp.MustCompile(`action="([^"]*)"`)

var testNow = func() time.Time { return time.Now().UTC() }
