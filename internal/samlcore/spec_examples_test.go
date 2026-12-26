// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestSpecExampleIsWrittenAsItWasRead(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		into     any
		expected []string
	}{
		// SAMLBind §3.4.8.
		{name: "ShouldKeepLogoutRequest", have: "bindings-logout-request.xml", into: &saml.LogoutRequest{}},
		{name: "ShouldKeepLogoutResponse", have: "bindings-logout-response.xml", into: &saml.LogoutResponse{}},
		// SAMLBind §3.6.7.
		{name: "ShouldNotReadArtifactOfAssertionNamespaceOfRequest", have: "bindings-artifact-resolve-request.xml", into: &saml.ArtifactResolve{}, expected: []string{"samlp:ArtifactResolve/saml:Artifact"}},
		{name: "ShouldNotReadArtifactOfAssertionNamespaceOfResponse", have: "bindings-artifact-resolve-response.xml", into: &saml.ArtifactResolve{}, expected: []string{"samlp:ArtifactResolve/saml:Artifact"}},
		{name: "ShouldNotReadLogoutRequestOfArtifactResponse", have: "bindings-artifact-response-request.xml", into: &saml.ArtifactResponse{}, expected: []string{"samlp:ArtifactResponse/samlp:LogoutRequest"}},
		{name: "ShouldNotReadLogoutResponseOfArtifactResponse", have: "bindings-artifact-response-response.xml", into: &saml.ArtifactResponse{}, expected: []string{"samlp:ArtifactResponse/samlp:LogoutResponse"}},
		// SAMLCore §5.4.6.
		{name: "ShouldKeepSignedResponse", have: "core-signed-response.xml", into: &saml.Response{}},
		// SAMLMeta §2.6.
		{name: "ShouldKeepIdentityProviderMetadata", have: "metadata-idp.xml", into: &saml.EntityDescriptor{}},
		{name: "ShouldKeepServiceProviderMetadata", have: "metadata-sp.xml", into: &saml.EntityDescriptor{}},
		// MetaRPI §2.4.
		{
			name: "ShouldDropLocationOfUnknownBinding", have: "metadata-rpi.xml", into: &saml.EntitiesDescriptor{},
			expected: []string{"md:EntitiesDescriptor/md:EntityDescriptor[2]/md:IDPSSODescriptor/md:SingleSignOnService@Location=https://idp.ohio-state.edu/idp/profile/Shibboleth/SSO"},
		},
		// MetaExtQuery §2.8.
		{name: "ShouldKeepOnlyCommonPartOfExtensionRole", have: "metadata-query-requester.xml", into: &saml.EntityDescriptor{}, expected: specExtensionRoleLosses},
		// MetaAlg §2.7.
		{
			name: "ShouldDropPlaceholderKey", have: "metadata-algsupport.xml", into: &saml.EntityDescriptor{},
			expected: []string{"md:EntityDescriptor/md:SPSSODescriptor/md:KeyDescriptor/ds:KeyInfo=...RSA key elided..."},
		},
		// MetaUI §2.5.
		{name: "ShouldKeepUserInterfaceInformation", have: "metadata-ui.xml", into: &saml.EntityDescriptor{}},
		// SAML Identity Assurance §3.6.
		{
			name: "ShouldKeepAssuranceCertification", have: "metadata-assurance.xml", into: &saml.EntityDescriptor{},
			expected: []string{"md:EntityDescriptor/md:IDPSSODescriptor/md:KeyDescriptor=..."},
		},
		// X.509 Deployment §3.5.
		{name: "ShouldKeepAttributeQuery", have: "x509-attribute-query.xml", into: &saml.AttributeQuery{}},
		{name: "ShouldKeepAttributeResponse", have: "x509-attribute-response.xml", into: &saml.Response{}},
		// X.509 Deployment §3.8.
		{
			name: "ShouldDropExtensionAttributeOfEndpoint", have: "x509-metadata-idp.xml", into: &saml.EntityDescriptor{},
			expected: []string{"md:EntityDescriptor/md:AttributeAuthorityDescriptor/md:AttributeService@query:supportsX509Query=true"},
		},
		{name: "ShouldKeepOnlyCommonPartOfQueryRole", have: "x509-metadata-sp.xml", into: &saml.EntityDescriptor{}, expected: specExtensionRoleLosses},
		// X.509 Deployment §4.5.
		{name: "ShouldKeepSelfQuery", have: "x509-self-query.xml", into: &saml.AttributeQuery{}},
		{
			name: "ShouldDropKeyInfoOfSubjectConfirmationData", have: "x509-self-assertion.xml", into: &saml.Assertion{},
			expected: []string{"saml:Assertion/saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData/ds:KeyInfo"},
		},
		// X.509 Deployment §4.6.1.
		{
			name: "ShouldDropExtensionAttributesOfEndpoint", have: "x509-metadata-idp-self.xml", into: &saml.EntityDescriptor{},
			expected: []string{
				"md:EntityDescriptor/md:AttributeAuthorityDescriptor/md:AttributeService@query:supportsX509Query=true",
				"md:EntityDescriptor/md:AttributeAuthorityDescriptor/md:AttributeService@query:supportsX509SelfQuery=true",
			},
		},
		// SAML Technical Overview §5.1.2.
		{name: "ShouldKeepAuthnRequest", have: "overview-authn-request.xml", into: &saml.AuthnRequest{}},
		{name: "ShouldKeepResponse", have: "overview-response.xml", into: &saml.Response{}},
		// SAML Technical Overview §5.1.3.
		{name: "ShouldKeepArtifactResolve", have: "overview-artifact-resolve.xml", into: &saml.ArtifactResolve{}},
		{name: "ShouldKeepArtifactResponse", have: "overview-artifact-response.xml", into: &saml.ArtifactResponse{}},
		// HoK §2.4.2.
		{name: "ShouldDropKeyInfoOfHolderOfKeyConfirmation", have: "subject-confirmation-holder-of-key.xml", into: &saml.SubjectConfirmation{}, expected: []string{
			"saml:SubjectConfirmation/saml:SubjectConfirmationData/ds:KeyInfo",
			"saml:SubjectConfirmation/saml:SubjectConfirmationData@xsi:type=saml:KeyInfoConfirmationDataType",
		}},
		// SAMLProf §8.4.7.
		{name: "ShouldDropDCEValueAttributes", have: "attribute-dce.xml", into: &saml.Assertion{}, expected: []string{
			"saml:Assertion/saml:AttributeStatement/saml:Attribute/saml:AttributeValue@dce:FriendlyName=example.com",
			"saml:Assertion/saml:AttributeStatement/saml:Attribute/saml:AttributeValue@xsi:type=dce:DCEValueType",
			"saml:Assertion/saml:AttributeStatement/saml:Attribute[2]/saml:AttributeValue@dce:FriendlyName=jdoe",
			"saml:Assertion/saml:AttributeStatement/saml:Attribute[2]/saml:AttributeValue@xsi:type=dce:DCEValueType",
			"saml:Assertion/saml:AttributeStatement/saml:Attribute[3]/saml:AttributeValue@dce:FriendlyName=cubicle-dwellers",
			"saml:Assertion/saml:AttributeStatement/saml:Attribute[3]/saml:AttributeValue@xsi:type=dce:DCEValueType",
			"saml:Assertion/saml:AttributeStatement/saml:Attribute[4]/saml:AttributeValue@dce:FriendlyName=cubicle-dwellers",
			"saml:Assertion/saml:AttributeStatement/saml:Attribute[4]/saml:AttributeValue@xsi:type=dce:DCEValueType",
			"saml:Assertion/saml:AttributeStatement/saml:Attribute[4]/saml:AttributeValue[2]@dce:FriendlyName=underpaid",
			"saml:Assertion/saml:AttributeStatement/saml:Attribute[4]/saml:AttributeValue[2]@xsi:type=dce:DCEValueType",
			"saml:Assertion/saml:AttributeStatement/saml:Attribute[5]/saml:AttributeValue@dce:FriendlyName=engineers",
			"saml:Assertion/saml:AttributeStatement/saml:Attribute[5]/saml:AttributeValue@dce:Realm=urn:uuid:00583221-a35f-10f9-8b6e-004005b13a2b",
			"saml:Assertion/saml:AttributeStatement/saml:Attribute[5]/saml:AttributeValue@xsi:type=dce:DCEValueType",
			"saml:Assertion/saml:Subject=...",
		}},
		// AttrExt §2.3.1.
		{name: "ShouldKeepOriginalIssuer", have: "attribute-original-issuer.xml", into: &saml.Attribute{}},
		// AttrExt §2.4.1.
		{name: "ShouldKeepLastModified", have: "attribute-last-modified.xml", into: &saml.Attribute{}},
		// X500 §2.7.
		{name: "ShouldKeepX500Encoding", have: "attribute-x500.xml", into: &saml.Attribute{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			message := specExampleMessage(t, tc.have)
			require.NoError(t, xml.Unmarshal(elementBytes(t, message), tc.into))

			assert.Equal(t, tc.expected, specLosses(message, specWritten(t, tc.into)))
		})
	}
}

func TestSpecExampleArtifacts(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		message  string
		expected string
	}{
		// SAMLBind §3.6.7.
		{name: "ShouldReadArtifactOfIdentityProvider", have: "bindings-artifact-logout-request.url", message: "bindings-artifact-resolve-request.xml", expected: "https://IdentityProvider.com/SAML"},
		{name: "ShouldReadArtifactOfServiceProvider", have: "bindings-artifact-logout-response.url", message: "bindings-artifact-resolve-response.xml", expected: "https://ServiceProvider.com/SAML"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			have := specExampleQuery(t, tc.have).Get("SAMLart")

			artifact, err := saml.ParseArtifact(have)
			require.NoError(t, err)
			assert.Equal(t, saml.ArtifactSourceID(tc.expected), artifact.SourceID)
			assert.Equal(t, have, artifact.String())
			assert.Equal(t, have, strings.TrimSpace(specExampleMessage(t, tc.message).FindElement("./Artifact").Text()))
		})
	}
}

func TestSpecExampleRedirects(t *testing.T) {
	testCases := []struct {
		name      string
		have      string
		parameter string
		expected  string
	}{
		// SAMLBind §3.4.8.
		{name: "ShouldReadLogoutRequest", have: "bindings-redirect-logout-request.url", parameter: "SAMLRequest", expected: "bindings-logout-request.xml"},
		{name: "ShouldReadLogoutResponse", have: "bindings-redirect-logout-response.url", parameter: "SAMLResponse", expected: "bindings-logout-response.xml"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			compressed, err := base64.StdEncoding.DecodeString(specExampleQuery(t, tc.have).Get(tc.parameter))
			require.NoError(t, err)

			message, err := io.ReadAll(NewSaferFlateReader(strings.NewReader(string(compressed))))
			require.NoError(t, err)

			actual, err := RootElement(message)
			require.NoError(t, err)
			assert.Empty(t, specLosses(specExampleMessage(t, tc.expected), actual))
		})
	}
}

func TestSpecExampleSimpleSignForms(t *testing.T) {
	testCases := []struct {
		name      string
		have      string
		parameter string
		expected  string
	}{
		// SimpleSign §2.11. The SAMLResponse of its second form is a LogoutRequest too.
		{name: "ShouldReadRequest", have: "simplesign-logout-request.html", parameter: "SAMLRequest", expected: "LogoutRequest"},
		{name: "ShouldReadResponse", have: "simplesign-logout-response.html", parameter: "SAMLResponse", expected: "LogoutRequest"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{}
			for _, field := range specFormField.FindAllStringSubmatch(string(specExample(t, tc.have)), -1) {
				form.Set(field[1], field[2])
			}

			signature := ReadSimpleSignature(form)
			require.NotNil(t, signature)
			assert.Equal(t, dsig.RSASHA1SignatureMethod, signature.SigAlg)

			message, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(form.Get(tc.parameter)), ""))
			require.NoError(t, err)
			assert.Equal(t, tc.expected, mustRootElement(message).Tag)
		})
	}
}

func specWritten(t *testing.T, message any) *etree.Element {
	t.Helper()

	var (
		el  *etree.Element
		err error
	)

	switch m := message.(type) {
	case interface{ Element() *etree.Element }:
		el = m.Element()
	case interface {
		Element() (*etree.Element, error)
	}:
		el, err = m.Element()
	default:
		data, err := xml.Marshal(message)
		require.NoError(t, err)

		return mustRootElement(data)
	}

	require.NoError(t, err)

	if el.SelectAttr("xmlns:saml") == nil {
		el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
	}

	return mustRootElement(elementBytes(t, el))
}

func specQualify(uri, name string) string {
	if prefix, ok := specNamespacePrefixes[uri]; ok {
		return prefix + ":" + name
	}

	if uri == "" {
		return name
	}

	return "{" + uri + "}" + name
}

func mustRootElement(data []byte) *etree.Element {
	el, err := RootElement(data)
	if err != nil {
		panic(err)
	}

	return el
}

func specExample(t *testing.T, name string) []byte {
	t.Helper()

	data, err := os.ReadFile(golden.Path(filepath.Join("spec", name)))
	require.NoError(t, err)

	return data
}

func specExampleQuery(t *testing.T, name string) url.Values {
	t.Helper()

	u, err := url.Parse(strings.TrimSpace(string(specExample(t, name))))
	require.NoError(t, err)

	return u.Query()
}

func specExampleMessage(t *testing.T, name string) *etree.Element {
	t.Helper()

	el := mustRootElement(specExample(t, name))
	if el.Tag != "Envelope" {
		return el
	}

	_, _, body, err := ParseSOAPEnvelope(specExample(t, name))
	require.NoError(t, err)

	return mustRootElement(elementBytes(t, DetachSOAPBodyChild(body)))
}

func specLosses(read, written *etree.Element) []string {
	before, after := map[string]int{}, map[string]int{}
	specFlatten(read, "", 1, before)
	specFlatten(written, "", 1, after)

	missing := map[string]bool{}

	for path, count := range before {
		if after[path] < count {
			missing[path] = true
		}
	}

	var losses []string

	for path := range missing {
		covered := slices.ContainsFunc([]string{"/", "@", "="}, func(separator string) bool {
			for i := range path {
				if strings.HasPrefix(path[i:], separator) && missing[path[:i]] {
					return true
				}
			}

			return false
		})
		if !covered {
			losses = append(losses, path)
		}
	}

	slices.Sort(losses)

	return losses
}

func specFlatten(el *etree.Element, parent string, position int, paths map[string]int) {
	name := specQualify(el.NamespaceURI(), el.Tag)
	if name == "ds:Signature" {
		return
	}

	path := parent + name
	if position > 1 {
		path += "[" + strconv.Itoa(position) + "]"
	}

	paths[path]++

	for _, attr := range el.Attr {
		if attr.Space == "xmlns" || attr.FullKey() == "xmlns" {
			continue
		}

		value := attr.Value
		if attr.Key == "type" && attr.Space != "" {
			prefix, local, _ := strings.Cut(value, ":")
			value = specQualify(specNamespace(el, prefix), local)
		}

		paths[path+"@"+specQualify(attr.NamespaceURI(), attr.Key)+"="+value]++
	}

	if text := strings.Join(strings.Fields(el.Text()), " "); text != "" {
		paths[path+"="+text]++
	}

	positions := map[string]int{}

	for _, child := range el.ChildElements() {
		sibling := specQualify(child.NamespaceURI(), child.Tag)
		positions[sibling]++

		specFlatten(child, path+"/", positions[sibling], paths)
	}
}

func specNamespace(el *etree.Element, prefix string) string {
	for ; el != nil; el = el.Parent() {
		if attr := el.SelectAttr("xmlns:" + prefix); attr != nil {
			return attr.Value
		}
	}

	return ""
}
