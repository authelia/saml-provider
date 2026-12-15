package xmlenc

import (
	"crypto"
	"crypto/aes"
	"crypto/des" //nolint: gosec
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // required for protocol support
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"

	//nolint:staticcheck,gosec // We should support this for legacy reasons.
	"golang.org/x/crypto/ripemd160"
)

var (
	// AES128CBC implements AES128-CBC symetric key mode for encryption and decryption.
	AES128CBC BlockCipher = CBC{
		keySize:   16,
		algorithm: "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
		cipher:    aes.NewCipher,
	}

	// AES192CBC implements AES192-CBC symetric key mode for encryption and decryption.
	AES192CBC BlockCipher = CBC{
		keySize:   24,
		algorithm: "http://www.w3.org/2001/04/xmlenc#aes192-cbc",
		cipher:    aes.NewCipher,
	}

	// AES256CBC implements AES256-CBC symetric key mode for encryption and decryption.
	AES256CBC BlockCipher = CBC{
		keySize:   32,
		algorithm: "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
		cipher:    aes.NewCipher,
	}

	// TripleDES implements 3DES in CBC mode for encryption and decryption.
	TripleDES BlockCipher = CBC{
		keySize:   24,
		algorithm: "http://www.w3.org/2001/04/xmlenc#tripledes-cbc",
		cipher:    des.NewTripleDESCipher,
	}
)

// ErrDecryptionFailed is returned for a ciphertext which does not decrypt to an acceptable plaintext: one in CBC
// mode whose padding is not valid, or one in GCM mode which fails authentication. It carries no detail, so that a
// caller which also rejects plaintext it can't parse, as the saml package does for CBC, can report that with the
// same error, and a sender of modified ciphertexts can't tell the failures apart.
//
// CBC doesn't protect the integrity of what it encrypts, and remains malleable whatever the padding check: the
// attacks on XML Encryption of Jager and Somorovsky (2011) need only learn whether a modified ciphertext decrypts
// to well-formed XML. A CBC ciphertext must only be decrypted when a signature or the peer vouches for it, and
// GCM should be used wherever the sender supports it.
var ErrDecryptionFailed = errors.New("xmlenc: decryption failed")

// ErrIncorrectTag is returned when Decrypt is passed an element which
// is neither an EncryptedType nor an EncryptedKey.
var ErrIncorrectTag = fmt.Errorf("tag must be an EncryptedType or EncryptedKey")

// whiteSpaceRemover removes what XML 1.0 §2.3 has as white space.
var whiteSpaceRemover = strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "")

var (
	// SHA1 implements the SHA-1 digest method (which is considered insecure).
	SHA1 = digestMethod{
		algorithm: "http://www.w3.org/2000/09/xmldsig#sha1",
		hash:      sha1.New,
		id:        crypto.SHA1,
	}

	// SHA256 implements the SHA-256 digest method.
	SHA256 = digestMethod{
		algorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
		hash:      sha256.New,
		id:        crypto.SHA256,
	}

	// SHA384 implements the SHA-384 digest method with the identifier of RFC 9231 §2.1.3 and XML Signature 1.1 §5.1,
	// which is the one that implementations write.
	SHA384 = digestMethod{
		algorithm: "http://www.w3.org/2001/04/xmldsig-more#sha384",
		hash:      sha512.New384,
		id:        crypto.SHA384,
	}

	// XMLEncSHA384 implements the SHA-384 digest method with the identifier of XML Encryption 1.1 §5.8.3, which
	// not every implementation knows. Both are accepted when decrypting, and this one is for a recipient that names it.
	XMLEncSHA384 = digestMethod{
		algorithm: "http://www.w3.org/2001/04/xmlenc#sha384",
		hash:      sha512.New384,
		id:        crypto.SHA384,
	}

	// SHA512 implements the SHA-512 digest method.
	SHA512 = digestMethod{
		algorithm: "http://www.w3.org/2001/04/xmlenc#sha512",
		hash:      sha512.New,
		id:        crypto.SHA512,
	}

	// RIPEMD160 implements the RIPEMD160 digest method.
	RIPEMD160 = digestMethod{
		algorithm: "http://www.w3.org/2001/04/xmlenc#ripemd160",
		hash:      ripemd160.New,
		id:        crypto.RIPEMD160,
	}
)

// The legacy digest methods use identifiers which are not part of any specification, but which some
// implementations write and expect. They are accepted when decrypting, and are only written if set
// as the DigestMethod of an encrypter, for a recipient which does not accept the standard identifiers.
var (
	// LegacySHA256 implements the SHA-256 digest method with its legacy identifier.
	LegacySHA256 = digestMethod{
		algorithm: "http://www.w3.org/2000/09/xmldsig#sha256",
		hash:      sha256.New,
		id:        crypto.SHA256,
	}

	// LegacySHA512 implements the SHA-512 digest method with its legacy identifier.
	LegacySHA512 = digestMethod{
		algorithm: "http://www.w3.org/2000/09/xmldsig#sha512",
		hash:      sha512.New,
		id:        crypto.SHA512,
	}
)

const (
	algorithmECDHES    = namespaceXMLEnc11 + "ECDH-ES"
	algorithmConcatKDF = namespaceXMLEnc11 + "ConcatKDF"
	namespaceXMLDSig   = "http://www.w3.org/2000/09/xmldsig#"
	namespaceXMLEnc    = "http://www.w3.org/2001/04/xmlenc#"
	namespaceXMLDSig11 = "http://www.w3.org/2009/xmldsig11#"
)

// namedCurves are the curves of XML Encryption 1.1 §5.6.4: P-256, which it requires, and P-384 and P-521, which it
// recommends.
var namedCurves = []namedCurve{
	{ecdh.P256(), elliptic.P256(), "urn:oid:1.2.840.10045.3.1.7"},
	{ecdh.P384(), elliptic.P384(), "urn:oid:1.3.132.0.34"},
	{ecdh.P521(), elliptic.P521(), "urn:oid:1.3.132.0.35"},
}

var testKey = func() *rsa.PrivateKey {
	//nolint:gosec
	const keyStr = `-----BEGIN RSA PRIVATE KEY-----
MIICXQIBAAKBgQDkXTUsWzRVpUHjbDpWCfYDfXmQ/q4LkaioZoTpu4ut1Q3eQC5t
gD14agJhgT8yzeY5S/YNlwCyuVkjuFyoyTHFX2IOPpz7jnh4KnQ+B1IH9fY/+kmk
zHJgxSUDJsdUMPgGpKt5hnEn7ziXAWXLc2udFbnHwhi9TXXwRHGi9wZ4YwIDAQAB
AoGBALNTnlXeqRI4W61DZ+v4ln/XIIeD9xiOoWrcVrNU2zL+g41ryQmkEqFkXcpD
vGUg2xFTXTz+v0WZ1y39sIW6uKFRYUfaNsF6iVfGAyx1VWK/jgtPnCWDQy26Eby0
BqpbZRy1a6MLYVEG/5bvZE01CDV4XttpTrNX91WWcYGduJxBAkEA6ED1ZOqIzBpu
c2KAo+bWmroCH8+cSDk0gVq6bnRB+EEhRCmo/VgvndWLxfexdGmDIOAIisB06N5a
GzBSCaEY/QJBAPu2cNvuuBNLwrlxPCwOEpIHYT4gJq8UMtg6O6N+u++nYCGhK6uo
VCmrKY+UewyNIcsLZF0jsNI2qJjiU1vQxN8CQQDfQJnigMQwlfO3/Ga1po6Buu2R
0IpkroB3G1R8GkrTrR+iGv2zUdKrwHsUOC2fPlFrB4+OeMOomRw6aG9jjDStAkB1
ztiZhuvuVAoKIv5HnDqC0CNqIUAZtzlozDB3f+xT6SFr+/Plfn4Nlod4JMVGhZNo
ZaeOlBLBAEX+cAcVtOs/AkBicZOAPv84ABmFfyhXhYaAuacaJLq//jg+t+URUOg+
XZS9naRmawEQxOkZQVoMeKgvu05+V4MniFqdQBINIkr5
-----END RSA PRIVATE KEY-----`

	b, _ := pem.Decode([]byte(keyStr))

	k, err := x509.ParsePKCS1PrivateKey(b.Bytes)
	if err != nil {
		panic(err)
	}

	return k
}()

var (
	// AES128GCM implements AES128-GCM mode for encryption and decryption.
	AES128GCM BlockCipher = GCM{
		keySize:   16,
		algorithm: "http://www.w3.org/2009/xmlenc11#aes128-gcm",
		cipher:    aes.NewCipher,
	}

	// AES192GCM implements AES192-GCM mode for encryption and decryption.
	AES192GCM BlockCipher = GCM{
		keySize:   24,
		algorithm: "http://www.w3.org/2009/xmlenc11#aes192-gcm",
		cipher:    aes.NewCipher,
	}

	// AES256GCM implements AES256-GCM mode for encryption and decryption.
	AES256GCM BlockCipher = GCM{
		keySize:   32,
		algorithm: "http://www.w3.org/2009/xmlenc11#aes256-gcm",
		cipher:    aes.NewCipher,
	}
)

// keyWrapIV is the default initial value of the AES Key Wrap of RFC 3394 §2.2.3.1.
var keyWrapIV = []byte{0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6}

var (
	// AES128KW is AES Key Wrap with a 128-bit key encryption key, which XML Encryption 1.1 §5.1 requires.
	AES128KW = AESKeyWrap{keySize: 16, algorithm: "http://www.w3.org/2001/04/xmlenc#kw-aes128"}

	// AES192KW is AES Key Wrap with a 192-bit key encryption key.
	AES192KW = AESKeyWrap{keySize: 24, algorithm: "http://www.w3.org/2001/04/xmlenc#kw-aes192"}

	// AES256KW is AES Key Wrap with a 256-bit key encryption key, which XML Encryption 1.1 §5.1 requires.
	AES256KW = AESKeyWrap{keySize: 32, algorithm: "http://www.w3.org/2001/04/xmlenc#kw-aes256"}
)

const (
	algorithmRSAOAEPMGF1P = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
	algorithmRSAOAEP2009  = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
	namespaceXMLEnc11     = "http://www.w3.org/2009/xmlenc11#"
	algorithmMGF1SHA1     = "http://www.w3.org/2009/xmlenc11#mgf1sha1"
	algorithmMGF1SHA224   = "http://www.w3.org/2009/xmlenc11#mgf1sha224"
	algorithmMGF1SHA256   = "http://www.w3.org/2009/xmlenc11#mgf1sha256"
	algorithmMGF1SHA384   = "http://www.w3.org/2009/xmlenc11#mgf1sha384"
	algorithmMGF1SHA512   = "http://www.w3.org/2009/xmlenc11#mgf1sha512"
)

// mgfAlgorithms are the mask generation functions of XML Encryption 1.1 §5.5.2, by the hash MGF1 uses.
var mgfAlgorithms = map[crypto.Hash]string{
	crypto.SHA1:   algorithmMGF1SHA1,
	crypto.SHA224: algorithmMGF1SHA224,
	crypto.SHA256: algorithmMGF1SHA256,
	crypto.SHA384: algorithmMGF1SHA384,
	crypto.SHA512: algorithmMGF1SHA512,
}

// mgfHashes are the hashes MGF1 uses, by the identifier of their mask generation function.
var mgfHashes = map[string]crypto.Hash{
	algorithmMGF1SHA1:   crypto.SHA1,
	algorithmMGF1SHA224: crypto.SHA224,
	algorithmMGF1SHA256: crypto.SHA256,
	algorithmMGF1SHA384: crypto.SHA384,
	algorithmMGF1SHA512: crypto.SHA512,
}

// digestIdentifierHashes are the hash functions named by the digest identifiers of XML Encryption §5.8, XML
// Encryption 1.1 §5.8, RFC 9231 §2.1, and the legacy identifiers of this package.
var digestIdentifierHashes = map[string]crypto.Hash{
	"http://www.w3.org/2000/09/xmldsig#sha1":        crypto.SHA1,
	"http://www.w3.org/2001/04/xmldsig-more#sha224": crypto.SHA224,
	"http://www.w3.org/2001/04/xmlenc#sha256":       crypto.SHA256,
	"http://www.w3.org/2001/04/xmldsig-more#sha384": crypto.SHA384,
	"http://www.w3.org/2001/04/xmlenc#sha384":       crypto.SHA384,
	"http://www.w3.org/2001/04/xmlenc#sha512":       crypto.SHA512,
	"http://www.w3.org/2001/04/xmlenc#ripemd160":    crypto.RIPEMD160,
	"http://www.w3.org/2000/09/xmldsig#sha256":      crypto.SHA256,
	"http://www.w3.org/2000/09/xmldsig#sha512":      crypto.SHA512,
}

// RandReader is a thunk that allows test to replace the source of randomness used by
// this package. By default it is Reader from crypto/rand.
var RandReader = rand.Reader

// The registries are guarded by registryMutex, as something may be registered while something else is decrypted.
var (
	registryMutex sync.RWMutex
	decrypters    = map[string]Decrypter{}
	digestMethods = map[string]DigestMethod{}
)
