package xmlenc

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/beevik/etree"
)

// ErrAlgorithmNotImplemented is returned when encryption used is not
// supported.
type ErrAlgorithmNotImplemented string

// Error implements the error interface.
func (e ErrAlgorithmNotImplemented) Error() string {
	return "algorithm is not implemented: " + string(e)
}

// ErrCannotFindRequiredElement is returned by Decrypt when a required
// element cannot be found.
type ErrCannotFindRequiredElement string

// Error implements the error interface.
func (e ErrCannotFindRequiredElement) Error() string {
	return "cannot find required element: " + string(e)
}

// ErrIncorrectTag is returned when Decrypt is passed an element which
// is neither an EncryptedType nor an EncryptedKey.
var ErrIncorrectTag = fmt.Errorf("tag must be an EncryptedType or EncryptedKey")

// ErrIncorrectKeyLength is returned when the fixed length key is not
// of the required length.
type ErrIncorrectKeyLength int

// Error implements the error interface.
func (e ErrIncorrectKeyLength) Error() string {
	return fmt.Sprintf("expected key to be %d bytes", int(e))
}

// ErrIncorrectKeyType is returned when the key is not the correct type.
type ErrIncorrectKeyType string

// Error implements the error interface.
func (e ErrIncorrectKeyType) Error() string {
	return fmt.Sprintf("expected key to be %s", string(e))
}

// ErrKeyAlgorithmNotAllowed is returned by Decrypt for an xenc:EncryptedKey whose EncryptionMethod names an
// algorithm that doesn't carry a key: anything but a key transport algorithm, such as RSA-OAEP (XML Encryption
// §5.4), or a symmetric key wrap (§5.6), whose key encryption key may be agreed with ECDH-ES (XML Encryption 1.1
// §5.6.4).
//
// A block cipher such as aes128-cbc or aes128-gcm is never one. Were it accepted, a sender could put a captured
// EncryptedKey, which legitimately holds a content key, in the KeyInfo of an EncryptedKey of its own, and have the
// recipient decrypt ciphertext of the sender's choosing under that content key: a CBC padding oracle, also when
// the data that the content key belongs to is encrypted in GCM mode.
type ErrKeyAlgorithmNotAllowed string

// Error implements the error interface.
func (e ErrKeyAlgorithmNotAllowed) Error() string {
	return "algorithm is not allowed for an EncryptedKey: " + string(e)
}

// Decrypt decrypts the encrypted data using the provided key. If the
// data are encrypted using AES or 3DEC, then the key should be a []byte.
// If the data are encrypted with PKCS1v15, RSA-OAEP-MGF1P or RSA-OAEP then key should
// be a *[rsa.PrivateKey], or another [crypto.Decrypter] with an RSA public key, which is given
// *[rsa.OAEPOptions] with the digest and the hash of the mask generation function, or nil options for
// PKCS1v15. PKCS1v15 is only supported after opting in, see PKCS1v15.
//
// The algorithm is the one that the EncryptionMethod of ciphertextEl names, of those registered with
// RegisterDecrypter. For an xenc:EncryptedKey it must be an RSA key transport or a KeyWrap, which never follow
// another EncryptedKey, or else ErrKeyAlgorithmNotAllowed is returned before anything is decrypted.
func Decrypt(key interface{}, ciphertextEl *etree.Element) ([]byte, error) {
	encryptionMethodEl := ciphertextEl.FindElement("./EncryptionMethod")
	if encryptionMethodEl == nil {
		return nil, ErrCannotFindRequiredElement("EncryptionMethod")
	}

	algorithm := encryptionMethodEl.SelectAttrValue("Algorithm", "")

	decrypter, ok := decrypterFor(algorithm)
	if !ok {
		return nil, ErrAlgorithmNotImplemented(algorithm)
	}

	if ciphertextEl.Tag == "EncryptedKey" && !carriesKeys(decrypter) {
		return nil, ErrKeyAlgorithmNotAllowed(algorithm)
	}

	return decrypter.Decrypt(key, ciphertextEl)
}

// carriesKeys reports whether decrypter is an algorithm that an EncryptedKey may name: an RSA key transport, or a
// symmetric key wrap. A decrypter that is also a BlockCipher never is, whatever else it implements.
func carriesKeys(decrypter Decrypter) bool {
	if _, ok := decrypter.(BlockCipher); ok {
		return false
	}

	switch decrypter.(type) {
	case RSA, *RSA, KeyWrap:
		return true
	}

	return false
}

// whiteSpaceRemover removes what XML 1.0 §2.3 has as white space.
var whiteSpaceRemover = strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "")

// decodeBase64 decodes the value of an element of the type base64Binary, as XML Encryption 1.1 §3.3 has CipherValue. White
// space may be anywhere in it (XML Schema Part 2 §3.2.16), as a value that is wrapped and indented has it.
func decodeBase64(value string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(whiteSpaceRemover.Replace(value))
}

func getCiphertext(encryptedKey *etree.Element) ([]byte, error) {
	ciphertextEl := encryptedKey.FindElement("./CipherData/CipherValue")
	if ciphertextEl == nil {
		return nil, fmt.Errorf("cannot find CipherData element containing a CipherValue element")
	}

	ciphertext, err := decodeBase64(ciphertextEl.Text())
	if err != nil {
		return nil, err
	}

	return ciphertext, nil
}

// validateRSAKeyIfPresent returns key as the RSA private key to decrypt encryptedKey with, and its public key. The
// key is an *[rsa.PrivateKey], or any other [crypto.Decrypter] whose public key is an *[rsa.PublicKey], such as a
// key in a hardware security module.
func validateRSAKeyIfPresent(key interface{}, encryptedKey *etree.Element) (crypto.Decrypter, error) {
	// A nil *rsa.PrivateKey in the interface has no public key to ask for.
	if nilKey, ok := key.(*rsa.PrivateKey); ok && nilKey == nil {
		return nil, errors.New("expected key to be a *rsa.PrivateKey")
	}

	rsaKey, ok := key.(crypto.Decrypter)
	if !ok {
		return nil, errors.New("expected key to be a *rsa.PrivateKey")
	}

	rsaPubKey, ok := rsaKey.Public().(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("expected key to be a *rsa.PrivateKey")
	}

	// extract and verify that the public key matches the certificate
	// this section is included to either let the service know up front
	// if the key will work, or let the service provider know which key
	// to use to decrypt the message. Either way, verification is not
	// security-critical.
	//nolint:staticcheck // Keep the later empty branch so that we know to address this at a later date.
	if el := encryptedKey.FindElement("./KeyInfo/X509Data/X509Certificate"); el != nil {
		certPEMbuf := el.Text()
		certPEMbuf = "-----BEGIN CERTIFICATE-----\n" + certPEMbuf + "\n-----END CERTIFICATE-----\n"

		certPEM, _ := pem.Decode([]byte(certPEMbuf))
		if certPEM == nil {
			return nil, fmt.Errorf("invalid certificate")
		}

		cert, err := x509.ParseCertificate(certPEM.Bytes)
		if err != nil {
			return nil, err
		}

		pubKey, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("expected certificate to be an *rsa.PublicKey")
		}

		if rsaPubKey.N.Cmp(pubKey.N) != 0 || rsaPubKey.E != pubKey.E {
			return nil, fmt.Errorf("certificate does not match provided key")
		}
	} else if el = encryptedKey.FindElement("./KeyInfo/X509Data/X509IssuerSerial"); el != nil {
		// TODO: determine how to validate the issuer serial information.
	}

	return rsaKey, nil
}
