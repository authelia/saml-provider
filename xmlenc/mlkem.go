package xmlenc

import (
	"crypto"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/beevik/etree"
)

// MLKEM implements Encrypter with the post-quantum key encapsulation of ML-KEM-768 or ML-KEM-1024 (FIPS 203), HKDF with
// SHA-384 and AES-256-GCM. There is no decrypter for it here.
//
// It is experimental. draft-eastlake-rfc9231bis-xmlsec-uris-12 defines the identifiers and has the ciphertext of ML-KEM
// be the CipherValue of the EncryptedKey, but not how the content encryption key is made from the shared secret, nor
// where the message says so. Here:
//
//   - The content encryption key is the 32 octets that HKDF (RFC 5869) derives from the shared secret, without a salt.
//     No key is encrypted.
//   - The info of the HKDF is a label, the identifier of ML-KEM and that of AES-256-GCM, separated by a zero octet, so
//     that the key is bound to the algorithms it is used with.
//   - The EncryptionMethod of the EncryptedKey has an xenc11:KeyDerivationMethod with these parameters, in the HKDFParams
//     of the draft (§3.8.1).
//
// That is what github.com/crewjam/saml does as well, and probably nothing else. If the draft comes to define it, this
// follows the draft, without what it does now.
//
// ASVS v5.0.0-11.2.2: cryptography has to be replaceable, up to post-quantum algorithms, of which this is the key
// encapsulation.
type MLKEM struct{}

// MLKEMAlgorithm returns the identifier of ML-KEM for the parameter set of key, which must be an
// *[mlkem.EncapsulationKey768] or an *[mlkem.EncapsulationKey1024], and false for any other.
func MLKEMAlgorithm(key crypto.PublicKey) (string, bool) {
	switch key := key.(type) {
	case *mlkem.EncapsulationKey768:
		return MLKEM768Algorithm, key != nil
	case *mlkem.EncapsulationKey1024:
		return MLKEM1024Algorithm, key != nil
	default:
		return "", false
	}
}

// Encrypt implements Encrypter. recipient is the key to encrypt to, an *[mlkem.EncapsulationKey768] or an
// *[mlkem.EncapsulationKey1024]. The nonce is that of AES-256-GCM, and should be nil for a random one.
func (e MLKEM) Encrypt(recipient any, plaintext []byte, nonce []byte) (*etree.Element, error) {
	algorithm, ok := MLKEMAlgorithm(recipient)
	if !ok {
		return nil, ErrIncorrectKeyType("*mlkem.EncapsulationKey768 or *mlkem.EncapsulationKey1024")
	}

	shared, ciphertext := recipient.(crypto.Encapsulator).Encapsulate()
	info := mlkemInfo(algorithm)

	// ASVS v5.0.0-11.4.1: a key is to be derived with an approved hash function, which is SHA-384 with HKDF.
	key, err := hkdf.Key(sha512.New384, shared, nil, info, AES256GCM.KeySize())
	if err != nil {
		return nil, err
	}

	id := make([]byte, 16)
	if _, err = io.ReadFull(RandReader, id); err != nil {
		return nil, err
	}

	keyInfoEl := etree.NewElement("ds:KeyInfo")
	keyInfoEl.CreateAttr("xmlns:ds", namespaceXMLDSig)

	encryptedKeyEl := keyInfoEl.CreateElement("xenc:EncryptedKey")
	encryptedKeyEl.CreateAttr("Id", fmt.Sprintf("_%x", id))
	encryptedKeyEl.CreateAttr("xmlns:xenc", namespaceXMLEnc)

	methodEl := encryptedKeyEl.CreateElement("xenc:EncryptionMethod")
	methodEl.CreateAttr("Algorithm", algorithm)

	derivationEl := methodEl.CreateElement("xenc11:KeyDerivationMethod")
	derivationEl.CreateAttr("xmlns:xenc11", namespaceXMLEnc11)
	derivationEl.CreateAttr("Algorithm", algorithmHKDF)

	paramsEl := derivationEl.CreateElement("dsig-more:HKDFParams")
	paramsEl.CreateAttr("xmlns:dsig-more", namespaceHKDF)
	paramsEl.CreateElement("dsig-more:PRF").CreateAttr("Algorithm", algorithmHMACSHA384)
	paramsEl.CreateElement("dsig-more:Info").SetText(base64.StdEncoding.EncodeToString([]byte(info)))
	paramsEl.CreateElement("dsig-more:KeyLength").SetText(strconv.Itoa(AES256GCM.KeySize()))

	encryptedKeyEl.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(ciphertext))

	encryptedDataEl, err := AES256GCM.Encrypt(key, plaintext, nonce)
	if err != nil {
		return nil, err
	}

	embedEncryptedKey(encryptedDataEl, keyInfoEl)

	return encryptedDataEl, nil
}

// mlkemInfo returns the info of the HKDF for the ML-KEM algorithm.
func mlkemInfo(algorithm string) string {
	return strings.Join([]string{mlkemInfoLabel, algorithm, AES256GCM.Algorithm()}, "\x00")
}
