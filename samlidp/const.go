// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"encoding/asn1"
	"encoding/base32"
	"encoding/xml"
	"html/template"
	"regexp"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/xhtml"
)

// maxEntityIDLength is the longest entity identifier that SAML2Int SDP-G04 allows a deployment to be named by, in
// characters. SAMLCore §8.3.6 allows 1024, so the entity identifier of a service provider may be longer.
const maxEntityIDLength = 256

// minimumECKeySize is the shortest EC public key that SAML2Int SDP-MD07 allows, in bits.
//
// ASVS v5.0.0-11.2.3: keys must have at least 128 bits of security, which a curve of 256 bits has.
const minimumECKeySize = 256

// encryptedNameIDFormat is the format that requests an EncryptedID, from SAMLCore §3.4.1.1.
const encryptedNameIDFormat = string(saml.EncryptedNameIDFormat)

// nonAlphanumeric matches the characters which are ignored in a name recognised by
// requestedNameAttributes.
var nonAlphanumeric = regexp.MustCompile("[^A-Za-z0-9]+")

// defaultResponseFormTemplate renders the page that posts a Response, when the configuration has no template for it.
//
// ASVS v5.0.0-1.2.1: output must be encoded for its context in HTML; html/template escapes every value as an attribute,
// and the URL as a URL.
var defaultResponseFormTemplate = template.Must(template.New("saml-post-form").Parse(xhtml.Head +
	`<form method="post" action="{{.URL}}" id="SAMLResponseForm"><div>` +
	`<input type="hidden" name="SAMLResponse" value="{{.SAMLResponse}}" />` +
	`{{if or .RelayState (not .Signature)}}<input type="hidden" name="RelayState" value="{{.RelayState}}" />{{end}}` +
	`{{if .Signature}}<input type="hidden" name="SigAlg" value="{{.SigAlg}}" />` +
	`<input type="hidden" name="Signature" value="{{.Signature}}" />{{end}}` +
	`<input id="SAMLSubmitButton" type="submit" value="Continue" /></div>` +
	`</form>` +
	`<script type="text/javascript">document.getElementById('SAMLSubmitButton').style.visibility='hidden';</script>` +
	`<script type="text/javascript">document.getElementById('SAMLResponseForm').submit();</script>` +
	xhtml.Foot))

// defaultLogoutRequestFormTemplate renders the page that posts a LogoutRequest, when the configuration has no template
// for it.
//
// ASVS v5.0.0-1.2.1: output must be encoded for its context in HTML; html/template escapes every value as an attribute,
// and the URL as a URL.
var defaultLogoutRequestFormTemplate = template.Must(template.New("saml-logout-request-form").Parse(xhtml.Head +
	`<form method="post" action="{{.URL}}" id="SAMLRequestForm"><div>` +
	`<input type="hidden" name="SAMLRequest" value="{{.SAMLRequest}}" />` +
	`{{if or .RelayState (not .Signature)}}<input type="hidden" name="RelayState" value="{{.RelayState}}" />{{end}}` +
	`{{if .Signature}}<input type="hidden" name="SigAlg" value="{{.SigAlg}}" />` +
	`<input type="hidden" name="Signature" value="{{.Signature}}" />{{end}}` +
	`<input id="SAMLSubmitButton" type="submit" value="Continue" /></div>` +
	`</form>` +
	`<script type="text/javascript">document.getElementById('SAMLSubmitButton').style.visibility='hidden';</script>` +
	`<script type="text/javascript">document.getElementById('SAMLRequestForm').submit();</script>` +
	xhtml.Foot))

// artifactResolutionServiceIndex is the index of the one ArtifactResolutionService in the metadata of the
// identity provider, and so the EndpointIndex of every artifact it issues (SAMLProf §5.5).
const artifactResolutionServiceIndex = 0

// defaultArtifactFormTemplate renders the page that posts an artifact, when the configuration has no template for it.
//
// ASVS v5.0.0-1.2.1: output must be encoded for its context in HTML; html/template escapes every value as an attribute,
// and the URL as a URL.
var defaultArtifactFormTemplate = template.Must(template.New("saml-artifact-form").Parse(xhtml.Head +
	`<form method="post" action="{{.URL}}" id="SAMLArtifactForm"><div>` +
	`<input type="hidden" name="SAMLart" value="{{.SAMLart}}" />` +
	`{{if .RelayState}}<input type="hidden" name="RelayState" value="{{.RelayState}}" />{{end}}` +
	`<input id="SAMLSubmitButton" type="submit" value="Continue" /></div>` +
	`</form>` +
	`<script type="text/javascript">document.getElementById('SAMLSubmitButton').style.visibility='hidden';</script>` +
	`<script type="text/javascript">document.getElementById('SAMLArtifactForm').submit();</script>` +
	xhtml.Foot))

const (
	// ecpNS is the namespace of the header blocks of the Enhanced Client or Proxy profile (SAMLProf §4.2.4).
	ecpNS = "urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp"

	// channelBindingNS is the namespace of the channel bindings extension, which ECP v2.0 uses.
	channelBindingNS = "urn:oasis:names:tc:SAML:protocol:ext:channel-binding"

	soapFaultStringAuthnRequest = "the request is not an acceptable authentication request"
)

// ecpUnderstoodHeaders are the header blocks that ServeECP accepts with mustUnderstand set. A cb:ChannelBindings
// block is understood only so that it is answered with the Response that ECP v2.0 §2.3.6.2 requires, in place of a
// MustUnderstand fault.
var ecpUnderstoodHeaders = []xml.Name{{Space: channelBindingNS, Local: "ChannelBindings"}}

// oidMLKEM768 and oidMLKEM1024 identify an ML-KEM key in a SubjectPublicKeyInfo (RFC 9935 §3).
var (
	oidMLKEM768  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	oidMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
)

// issuanceDigestMethods are the identifiers that Issuance.DigestMethod may have.
//
// ASVS v5.0.0-11.4.3: a signature must use a collision resistant hash; SHA-1 is only used if the IssuancePolicy or the
// signature method of the key chooses it.
var issuanceDigestMethods = []string{
	"http://www.w3.org/2000/09/xmldsig#sha1",
	"http://www.w3.org/2001/04/xmlenc#sha256",
	"http://www.w3.org/2001/04/xmldsig-more#sha384",
	"http://www.w3.org/2001/04/xmlenc#sha512",
}

var (
	// frontChannelLogoutBindings are the bindings a LogoutRequest is sent on while the browser is at the identity
	// provider, in order of preference. A request on the SOAP binding is still sent without the browser.
	frontChannelLogoutBindings = []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding, saml.SOAPBinding}

	// backChannelLogoutBindings are the bindings a LogoutRequest is sent on without the browser.
	backChannelLogoutBindings = []string{saml.SOAPBinding}
)

// contactTypes are the values of the contactType of a ContactPerson (SAMLMeta §2.3.2.2).
var contactTypes = []string{"technical", "support", "administrative", "billing", "other"}

// maxSPProvidedIDLength is the longest NewID, in characters, that a service provider may register as its
// SPProvidedID. SAMLCore doesn't limit it; this is the limit that §8.3.7 puts on a persistent identifier, which
// it is carried beside in every NameID from then on.
const maxSPProvidedIDLength = 256

// minPersistentNameIDSecretLength is the shortest PersistentNameIDProvider.Secret, in bytes, which is the size of
// the output of the HMAC that it keys.
//
// ASVS v5.0.0-11.2.3: a primitive must have at least 128 bits of security; the key of the HMAC has at least 256 bits.
const minPersistentNameIDSecretLength = 32

// persistentNameIDLabel is the first field of what the secret authenticates to derive an identifier, which keeps
// the derivation apart from any other use of the secret.
const persistentNameIDLabel = "saml-persistent-nameid-v1"

// persistentNameIDEncoding encodes a derived identifier. Base32 has one case, so the identifier survives a service
// provider that compares or stores it without regard to case, and it only has characters that the uniqueID of a
// pairwise-id may have.
var persistentNameIDEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// maxPersistentNameIDAttempts is how often a change of a record is tried while other requests keep changing it.
const maxPersistentNameIDAttempts = 5

// maxAssertionIDRefs is the most assertions that one AssertionIDRequest may ask for. Each one is looked up and
// encrypted, so this bounds the work of one request.
//
// ASVS v5.0.0-15.2.2: functionality that is demanding of resources must be limited; one request can ask for this many
// assertions at most.
const maxAssertionIDRefs = 32

// assertionURIContentType is the MIME type of an assertion on the SAML URI binding (SAMLBind §3.7.4).
const assertionURIContentType = "application/samlassertion+xml"

const (
	// replayKindPrincipal is the kind of the key that an identity provider gives a PrincipalReplayStore for a
	// principal.
	replayKindPrincipal = "principal"

	// replayKindServiceProvider is the kind of the key that an identity provider gives a ServiceProviderReplayStore for
	// a service provider.
	replayKindServiceProvider = "serviceprovider"
)

const replayKindAuthnRequest = "authnrequest"

const replayKindAttributeQuery = "attributequery"

const replayKindAuthnQuery = "authnquery"

const replayKindAssertionIDRequest = "assertionidrequest"

const replayKindManageNameIDRequest = "managenameidrequest"

const replayKindNameIDMappingRequest = "nameidmappingrequest"

// defaultHTTPClientTimeout is the timeout of the client that httpClient returns when HTTPClient is not set.
//
// ASVS v5.0.0-13.2.6: a connection to another service must have a timeout.
const defaultHTTPClientTimeout = 10 * time.Second

// subjectIdentifier and subjectIdentifierScope are the syntax that the profile gives the value of both attributes
// and its scope: a uniqueID of 1 to 127 ASCII letters, digits, "=" and "-", then "@", then a scope of 1 to 127 ASCII
// letters, digits, "-" and ".", each of which starts with a letter or a digit. \z rather than $ is the end of the
// value, which a trailing newline is not part of.
var (
	// ASVS v5.0.0-1.3.12, v5.0.0-2.2.1: input must be validated against a pattern that cannot backtrack exponentially;
	// this one is anchored and bounded, and Go matches in linear time.
	subjectIdentifier      = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9=-]{0,126}@[A-Za-z0-9][A-Za-z0-9.-]{0,126}\z`)
	subjectIdentifierScope = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9.-]{0,126}\z`)
)

// metadataQueryAccept is the media type that the SAML profile of the Metadata Query Protocol §2.1 has a request ask
// for.
const metadataQueryAccept = "application/samlmetadata+xml"

// maxServiceProviderIDLength is the longest entity identifier that SAMLCore §8.3.6 allows, in characters. A service
// provider isn't held to the shorter one of SAML2Int, as maxEntityIDLength is for this identity provider.
//
// ASVS v5.0.0-2.2.1: input must be within its expected range; a longer entity ID is not looked up.
const maxServiceProviderIDLength = 1024
