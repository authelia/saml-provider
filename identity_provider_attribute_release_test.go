package saml

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/golden"
)

const (
	uriAttrNameFormat         = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
	basicAttrNameFormat       = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
	unspecifiedAttrNameFormat = "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"

	mailAttributeName        = "urn:oid:0.9.2342.19200300.100.1.3"
	uidAttributeName         = "urn:oid:0.9.2342.19200300.100.1.1"
	affiliationAttributeName = "urn:oid:1.3.6.1.4.1.5923.1.1.1.1"
)

type attributeReleasePolicyFunc func(AttributeReleaseRequest, *Session, []Attribute) ([]Attribute, error)

func (f attributeReleasePolicyFunc) ReleaseAttributes(req AttributeReleaseRequest, session *Session, candidates []Attribute) ([]Attribute, error) {
	return f(req, session, candidates)
}

// releaseEveryAttribute releases every candidate, for tests of how attributes are stated rather than
// which are released.
var releaseEveryAttribute = attributeReleasePolicyFunc(func(_ AttributeReleaseRequest, _ *Session, candidates []Attribute) ([]Attribute, error) {
	return candidates, nil
})

// attributeReleaseSession returns a session with a value for every attribute that
// DefaultAssertionMaker can release.
func attributeReleaseSession() *Session {
	return &Session{
		ID:                     "f00df00df00d",
		NameID:                 "alice",
		NameIDFormat:           string(EmailAddressNameIDFormat),
		UserName:               "alice",
		UserEmail:              "alice@example.com",
		UserCommonName:         "Alice Smith",
		UserSurname:            "Smith",
		UserGivenName:          "Alice",
		UserScopedAffiliation:  "member@example.com",
		EduPersonPrincipalName: "alice@example.com",
		SubjectID:              "alice@example.com",
		Groups:                 []string{"Users", "Administrators"},
		CustomAttributes: []Attribute{{
			Name:   "employeeNumber",
			Values: []AttributeValue{{Type: "xs:string", Value: "42"}},
		}, NewX500Attribute("2.5.4.20", "telephoneNumber", "+1 555 0100")},
	}
}

// attributeReleaseRequest returns a request from the test service provider, whose metadata lists
// services. index is the AttributeConsumingServiceIndex of the request.
func attributeReleaseRequest(t *testing.T, test *IdentityProviderTest, index string, services ...AttributeConsumingService) *IdpAuthnRequest {
	t.Helper()

	metadata := test.SP.Metadata()
	metadata.SPSSODescriptors[0].AttributeConsumingServices = services
	req := &IdpAuthnRequest{
		IDP:                     &test.IDP,
		Now:                     TimeNow(),
		ServiceProviderMetadata: metadata,
		SPSSODescriptor:         &metadata.SPSSODescriptors[0],
		ACSEndpoint:             &metadata.SPSSODescriptors[0].AssertionConsumerServices[0],
		Request:                 AuthnRequest{ID: "id-1", AttributeConsumingServiceIndex: index},
	}
	req.HTTPRequest, _ = http.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", nil)

	return req
}

func requested(name, nameFormat string, values ...string) RequestedAttribute {
	attribute := RequestedAttribute{Attribute: Attribute{Name: name, NameFormat: nameFormat}}
	for _, value := range values {
		attribute.Values = append(attribute.Values, AttributeValue{Type: "xs:string", Value: value})
	}

	return attribute
}

func service(index int, isDefault *bool, attributes ...RequestedAttribute) AttributeConsumingService {
	return AttributeConsumingService{
		Index:               index,
		IsDefault:           isDefault,
		ServiceNames:        []LocalizedName{{Lang: "en", Value: "service"}},
		RequestedAttributes: attributes,
	}
}

// releasedAttributes makes an assertion for req and returns the attributes it releases.
func releasedAttributes(t *testing.T, req *IdpAuthnRequest, session *Session) []Attribute {
	t.Helper()
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(req, session))

	switch len(req.Assertion.AttributeStatements) {
	case 0:
		return nil
	case 1:
		require.True(t, len(req.Assertion.AttributeStatements[0].Attributes) != 0, "empty AttributeStatement")
		return req.Assertion.AttributeStatements[0].Attributes
	default:
		t.Fatalf("expected at most one AttributeStatement, got %d", len(req.Assertion.AttributeStatements))
		return nil
	}
}

func attributeNames(attributes []Attribute) []string {
	names := make([]string, 0, len(attributes))
	for _, attribute := range attributes {
		names = append(names, attribute.Name)
	}

	return names
}

func TestDefaultAttributeReleasePolicyReleasesNothingUnrequested(t *testing.T) {
	for name, services := range map[string][]AttributeConsumingService{
		"no service":                    nil,
		"service without any attribute": {service(0, nil)},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req := attributeReleaseRequest(t, test, "", services...)
			assert.Len(t, releasedAttributes(t, req, attributeReleaseSession()), 0)
			assert.Len(t, req.Assertion.AttributeStatements, 0)
			assert.Equal(t, req.Assertion.Subject.NameID.Value, "alice")
		})
	}
}

func TestDefaultAttributeReleasePolicyReleasesOnlyRequested(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := attributeReleaseRequest(t, test, "", service(0, nil,
		requested(affiliationAttributeName, uriAttrNameFormat),
		requested(mailAttributeName, uriAttrNameFormat),
		requested("urn:oid:2.16.840.1.113730.3.1.241", uriAttrNameFormat), // displayName, which the session lacks.
	))

	attributes := releasedAttributes(t, req, attributeReleaseSession())
	assert.Equal(t, attributeNames(attributes), []string{mailAttributeName, affiliationAttributeName})
	assert.Equal(t, attributes[0], Attribute{
		FriendlyName: "mail",
		Name:         mailAttributeName,
		NameFormat:   uriAttrNameFormat,
		Attrs:        []xml.Attr{x500EncodingAttr()},
		Values:       []AttributeValue{{Type: "xs:string", Value: "alice@example.com"}},
	})
}

func TestDefaultAttributeReleasePolicyReleasesRequestedCustomAttributes(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := attributeReleaseRequest(t, test, "", service(0, nil, requested("employeeNumber", "")))
	assert.Equal(t, attributeNames(releasedAttributes(t, req, attributeReleaseSession())), []string{"employeeNumber"})
}

// TestDefaultAttributeReleasePolicyMatchesNameFormat checks that an omitted NameFormat is unspecified,
// as SAMLCore §2.7.3.1 and errata E89 say, and that unspecified is compatible with any format.
func TestDefaultAttributeReleasePolicyMatchesNameFormat(t *testing.T) {
	for name, tc := range map[string]struct {
		requested RequestedAttribute
		released  bool
	}{
		"same format":              {requested(mailAttributeName, uriAttrNameFormat), true},
		"omitted format":           {requested(mailAttributeName, ""), true},
		"unspecified format":       {requested(mailAttributeName, unspecifiedAttrNameFormat), true},
		"other format":             {requested(mailAttributeName, basicAttrNameFormat), false},
		"name differs in case":     {requested(strings.ToUpper(mailAttributeName), uriAttrNameFormat), false},
		"custom attribute any fmt": {requested("employeeNumber", uriAttrNameFormat), true},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req := attributeReleaseRequest(t, test, "", service(0, nil, tc.requested))

			attributes := releasedAttributes(t, req, attributeReleaseSession())
			if tc.released {
				assert.Equal(t, attributeNames(attributes), []string{tc.requested.Name})
			} else {
				assert.Len(t, attributes, 0)
			}
		})
	}
}

// TestDefaultAttributeReleasePolicyIgnoresFriendlyName checks that FriendlyName doesn't identify an
// attribute, as SAMLCore §2.7.3.1 forbids.
func TestDefaultAttributeReleasePolicyIgnoresFriendlyName(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	byFriendlyName := requested("urn:example:mail", uriAttrNameFormat)
	byFriendlyName.FriendlyName = "mail"
	req := attributeReleaseRequest(t, test, "", service(0, nil, byFriendlyName))
	assert.Len(t, releasedAttributes(t, req, attributeReleaseSession()), 0)
}

// TestDefaultAttributeReleasePolicyReleasesRequestedValues checks that only the values listed by a
// RequestedAttribute are released, as SAMLMeta §2.4.4.2 says only they are relevant to the service.
func TestDefaultAttributeReleasePolicyReleasesRequestedValues(t *testing.T) {
	t.Run("matching value", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(affiliationAttributeName, uriAttrNameFormat, "Administrators", "Nobody")))
		attributes := releasedAttributes(t, req, attributeReleaseSession())
		require.Len(t, attributes, 1)
		assert.Equal(t, attributes[0].Values, []AttributeValue{{Type: "xs:string", Value: "Administrators"}})
	})

	t.Run("no matching value", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(affiliationAttributeName, uriAttrNameFormat, "Nobody")))
		assert.Len(t, releasedAttributes(t, req, attributeReleaseSession()), 0)
	})
}

// TestDefaultAttributeReleasePolicyReleasesRequestedNameIDValues checks that a NameID value is
// compared by its content and qualifiers, as its AttributeValue has no text of its own.
func TestDefaultAttributeReleasePolicyReleasesRequestedNameIDValues(t *testing.T) {
	candidate := NameID{Format: string(PersistentNameIDFormat), NameQualifier: "https://idp.example.com", Value: "alice"}
	for name, tc := range map[string]struct {
		requested NameID
		released  bool
	}{
		"same NameID":            {candidate, true},
		"different content":      {NameID{Format: candidate.Format, NameQualifier: candidate.NameQualifier, Value: "mallory"}, false},
		"different qualifier":    {NameID{Format: candidate.Format, NameQualifier: "https://other.example.com", Value: "alice"}, false},
		"different format":       {NameID{Format: string(TransientNameIDFormat), NameQualifier: candidate.NameQualifier, Value: "alice"}, false},
		"different SPProvidedID": {NameID{Format: candidate.Format, NameQualifier: candidate.NameQualifier, SPProvidedID: "a", Value: "alice"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			wanted := requested("urn:oid:1.3.6.1.4.1.5923.1.1.1.10", uriAttrNameFormat)
			wanted.Values = []AttributeValue{{NameID: &tc.requested}}
			req := attributeReleaseRequest(t, test, "", service(0, nil, wanted))

			session := attributeReleaseSession()
			nameID := candidate
			session.CustomAttributes = append(session.CustomAttributes, Attribute{
				Name:       "urn:oid:1.3.6.1.4.1.5923.1.1.1.10",
				NameFormat: uriAttrNameFormat,
				Values:     []AttributeValue{{NameID: &nameID}},
			})

			attributes := releasedAttributes(t, req, session)
			if tc.released {
				require.Len(t, attributes, 1)
				assert.Equal(t, attributes[0].Values, []AttributeValue{{NameID: &candidate}})
			} else {
				assert.Len(t, attributes, 0)
			}
		})
	}
}

// TestDefaultAssertionMakerCopiesCustomAttributes checks that an AttributeReleasePolicy which changes
// its candidates can't change the custom attributes of the session.
func TestDefaultAssertionMakerCopiesCustomAttributes(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.IDP.AttributeReleasePolicy = attributeReleasePolicyFunc(func(_ AttributeReleaseRequest, _ *Session, candidates []Attribute) ([]Attribute, error) {
		for i := range candidates {
			for j := range candidates[i].Values {
				candidates[i].Values[j].Value = "changed"
				if candidates[i].Values[j].NameID != nil {
					candidates[i].Values[j].NameID.Value = "changed"
				}
			}
		}

		return candidates, nil
	})
	req := attributeReleaseRequest(t, test, "")

	session := attributeReleaseSession()
	session.CustomAttributes = append(session.CustomAttributes, Attribute{
		Name:   "urn:oid:1.3.6.1.4.1.5923.1.1.1.10",
		Values: []AttributeValue{{NameID: &NameID{Value: "alice"}}},
	})
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(req, session))
	assert.Equal(t, session.CustomAttributes[0].Values[0].Value, "42")
	assert.Equal(t, session.CustomAttributes[2].Values[0].NameID.Value, "alice")
}

// TestDefaultAssertionMakerCopiesCustomAttributeAttrs checks that an AttributeReleasePolicy which edits
// the Attrs of its candidates in place can't change those of the custom attributes of the session.
func TestDefaultAssertionMakerCopiesCustomAttributeAttrs(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.IDP.AttributeReleasePolicy = attributeReleasePolicyFunc(func(_ AttributeReleaseRequest, _ *Session, candidates []Attribute) ([]Attribute, error) {
		for i := range candidates {
			for j := range candidates[i].Attrs {
				candidates[i].Attrs[j].Value = "changed"
			}
		}

		return candidates, nil
	})
	req := attributeReleaseRequest(t, test, "")

	session := attributeReleaseSession()
	session.CustomAttributes = append(session.CustomAttributes, NewX500Attribute("2.5.4.3", "cn", "alice"))
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(req, session))
	assert.Equal(t, session.CustomAttributes[len(session.CustomAttributes)-1].Attrs, []xml.Attr{x500EncodingAttr()})
}

// TestDefaultAssertionMakerReleasesEmailUnderRequestedName checks the attributes that a service
// provider may request under its own name, such as "email".
func TestDefaultAssertionMakerReleasesEmailUnderRequestedName(t *testing.T) {
	for name, tc := range map[string]struct {
		requested RequestedAttribute
		value     string
	}{
		"basic":             {requested("email", basicAttrNameFormat), "alice@example.com"},
		"omitted format":    {requested("Email", ""), "alice@example.com"},
		"unspecified":       {requested("EmailAddress", unspecifiedAttrNameFormat), "alice@example.com"},
		"mixed case":        {requested("First_Name", basicAttrNameFormat), "Alice"},
		"common name":       {requested("FullName", basicAttrNameFormat), "Alice Smith"},
		"surname":           {requested("lastName", basicAttrNameFormat), "Smith"},
		"user":              {requested("UserID", basicAttrNameFormat), "alice"},
		"uri format":        {requested("email", uriAttrNameFormat), ""},
		"unknown attribute": {requested("shoe_size", basicAttrNameFormat), ""},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req := attributeReleaseRequest(t, test, "", service(0, nil, tc.requested))

			attributes := releasedAttributes(t, req, attributeReleaseSession())
			if tc.value == "" {
				assert.Len(t, attributes, 0)
				return
			}

			assert.Equal(t, attributes, []Attribute{{
				Name:       tc.requested.Name,
				NameFormat: tc.requested.NameFormat,
				Values:     []AttributeValue{{Type: "xs:string", Value: tc.value}},
			}})
		})
	}
}

func TestDefaultAssertionMakerOmitsEmptyRequestedNameAttributes(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := attributeReleaseRequest(t, test, "", service(0, nil,
		requested("email", basicAttrNameFormat),
		requested("first_name", basicAttrNameFormat),
		requested("uid", basicAttrNameFormat),
	))
	attributes := releasedAttributes(t, req, &Session{ID: "s", NameID: "alice", UserName: "alice"})
	assert.Equal(t, attributeNames(attributes), []string{"uid"})
}

func TestDefaultAssertionMakerReleasesRequestedNameOnce(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := attributeReleaseRequest(t, test, "", service(0, nil,
		requested("email", basicAttrNameFormat),
		requested("email", basicAttrNameFormat),
	))
	assert.Len(t, releasedAttributes(t, req, attributeReleaseSession()), 1)
}

// TestAttributeConsumingServiceDefault checks the default rules of SAMLMeta §2.4.4, as changed by
// errata E87.
func TestAttributeConsumingServiceDefault(t *testing.T) {
	yes, no := true, false
	for name, tc := range map[string]struct {
		services []AttributeConsumingService
		index    int
	}{
		"only service":                {[]AttributeConsumingService{service(4, nil)}, 4},
		"isDefault true":              {[]AttributeConsumingService{service(1, nil), service(2, &yes)}, 2},
		"skips isDefault false":       {[]AttributeConsumingService{service(1, &no), service(2, nil)}, 2},
		"first when all are not":      {[]AttributeConsumingService{service(1, &no), service(2, &no)}, 1},
		"true before omitted":         {[]AttributeConsumingService{service(1, nil), service(2, &no), service(3, &yes)}, 3},
		"first of several isDefaults": {[]AttributeConsumingService{service(1, &no), service(2, nil), service(3, nil)}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			got := attributeReleaseRequest(t, test, "", tc.services...).AttributeConsumingService()
			require.NotNil(t, got)
			assert.Equal(t, got.Index, tc.index)
		})
	}

	t.Run("none", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		assert.True(t, attributeReleaseRequest(t, test, "").AttributeConsumingService() == nil)
	})

	t.Run("no SPSSODescriptor", func(t *testing.T) {
		assert.True(t, (&IdpAuthnRequest{}).AttributeConsumingService() == nil)
	})
}

// TestAttributeConsumingServiceIndex checks that the service named by the AttributeConsumingServiceIndex
// of the request is used, as SAMLCore §3.4.1 describes, and that an index which doesn't name one of
// the services selects none, rather than the default.
func TestAttributeConsumingServiceIndex(t *testing.T) {
	yes := true
	services := []AttributeConsumingService{
		service(1, &yes, requested(mailAttributeName, uriAttrNameFormat)),
		service(2, nil, requested(uidAttributeName, uriAttrNameFormat)),
	}

	for name, tc := range map[string]struct {
		index    string
		released []string
	}{
		"no index":       {"", []string{mailAttributeName}},
		"default index":  {"1", []string{mailAttributeName}},
		"other index":    {"2", []string{uidAttributeName}},
		"leading zero":   {"02", []string{uidAttributeName}},
		"unknown index":  {"3", nil},
		"invalid index":  {"two", nil},
		"negative index": {"-1", nil},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req := attributeReleaseRequest(t, test, tc.index, services...)

			attributes := releasedAttributes(t, req, attributeReleaseSession())
			if tc.released == nil {
				assert.Len(t, attributes, 0)
				assert.Nil(t, req.AttributeConsumingService())

				return
			}

			assert.Equal(t, attributeNames(attributes), tc.released)
		})
	}
}

func TestDefaultAssertionMakerUsesConfiguredAttributeReleasePolicy(t *testing.T) {
	t.Run("receives every candidate", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		var candidates []Attribute

		test.IDP.AttributeReleasePolicy = attributeReleasePolicyFunc(func(_ AttributeReleaseRequest, _ *Session, c []Attribute) ([]Attribute, error) {
			candidates = c
			return c, nil
		})
		req := attributeReleaseRequest(t, test, "")
		attributes := releasedAttributes(t, req, attributeReleaseSession())
		assert.Equal(t, attributeNames(candidates), []string{
			uidAttributeName,
			mailAttributeName,
			"urn:oid:1.3.6.1.4.1.5923.1.1.1.6",
			"urn:oid:2.5.4.4",
			"urn:oid:2.5.4.42",
			"urn:oid:2.5.4.3",
			"urn:oid:1.3.6.1.4.1.5923.1.1.1.9",
			"employeeNumber",
			"urn:oid:2.5.4.20",
			affiliationAttributeName,
			"urn:oasis:names:tc:SAML:attribute:subject-id",
		})
		assert.Equal(t, attributes, candidates)
	})

	t.Run("releases nothing", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.IDP.AttributeReleasePolicy = attributeReleasePolicyFunc(func(AttributeReleaseRequest, *Session, []Attribute) ([]Attribute, error) {
			return nil, nil
		})
		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(mailAttributeName, uriAttrNameFormat)))
		assert.Len(t, releasedAttributes(t, req, attributeReleaseSession()), 0)
	})

	t.Run("refuses", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.IDP.AttributeReleasePolicy = attributeReleasePolicyFunc(func(AttributeReleaseRequest, *Session, []Attribute) ([]Attribute, error) {
			return nil, errors.New("refused")
		})
		req := attributeReleaseRequest(t, test, "")
		assert.ErrorContains(t, DefaultAssertionMaker{}.MakeAssertion(req, attributeReleaseSession()), "refused")
	})
}

// TestServeSSOReleasesAttributesOfRequestedService checks that the AttributeConsumingServiceIndex of a
// posted request selects the attributes which are released.
func TestServeSSOReleasesAttributesOfRequestedService(t *testing.T) {
	yes := true
	test := NewIdentityProviderTest(t, applyKey)
	test.IDP.ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ *http.Request, serviceProviderID string) (*EntityDescriptor, error) {
			if serviceProviderID != test.SP.MetadataURL.String() {
				return nil, os.ErrNotExist
			}

			metadata := test.SP.Metadata()
			metadata.SPSSODescriptors[0].AttributeConsumingServices = []AttributeConsumingService{
				service(1, &yes, requested(mailAttributeName, uriAttrNameFormat)),
				service(2, nil, requested(uidAttributeName, uriAttrNameFormat)),
			}

			return metadata, nil
		},
	}
	session := attributeReleaseSession()
	test.IDP.SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session { return session },
	}

	var released []Attribute

	test.IDP.AttributeReleasePolicy = attributeReleasePolicyFunc(func(req AttributeReleaseRequest, session *Session, candidates []Attribute) ([]Attribute, error) {
		var err error

		assert.NotNil(t, req.AuthnRequest)
		assert.Nil(t, req.Query)
		assert.Len(t, req.Requested, 0)
		assert.Equal(t, req.ServiceProviderMetadata.EntityID, test.SP.MetadataURL.String())
		assert.NotNil(t, req.HTTPRequest)

		released, err = DefaultAttributeReleasePolicy{}.ReleaseAttributes(req, session, candidates)

		return released, err
	})

	request, err := test.SP.MakeAuthenticationRequest("https://idp.example.com/saml/sso", HTTPPostBinding, HTTPPostBinding)
	require.NoError(t, err)

	request.AttributeConsumingServiceIndex = "2"
	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	test.IDP.ServeSSO(w, r)
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())
	_, response := postedResponse(t, w.Body.String())
	assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
	assert.Equal(t, attributeNames(released), []string{uidAttributeName})
}

func TestDefaultAssertionMakerReleasesX500CustomAttribute(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req := attributeReleaseRequest(t, test, "", service(0, nil, requested("urn:oid:2.5.4.20", uriAttrNameFormat)))

	attributes := releasedAttributes(t, req, attributeReleaseSession())
	require.Len(t, attributes, 1)
	assert.Equal(t, attributes[0], NewX500Attribute("2.5.4.20", "telephoneNumber", "+1 555 0100"))
}

// fullAttributeSession is attributeReleaseSession with a value for every field that DefaultAssertionMaker states.
func fullAttributeSession() *Session {
	session := attributeReleaseSession()
	session.UserDisplayName = "Alice Smith"

	return session
}

// assertX500Encoded asserts that every attribute named urn:oid: states x500:Encoding="LDAP", and that there are at
// least that many of them.
func assertX500Encoded(t *testing.T, attributes []Attribute, least int) {
	t.Helper()

	n := 0

	for _, attribute := range attributes {
		if strings.HasPrefix(attribute.Name, "urn:oid:") {
			n++

			assert.Equal(t, attribute.Attrs, []xml.Attr{x500EncodingAttr()}, "attribute %s", attribute.FriendlyName)
		}
	}

	assert.GreaterOrEqual(t, n, least)
}

// assertAttributeElementsBindX500 asserts that each saml:Attribute under el that has an x500:Encoding declares the
// x500 prefix itself, and that the attributes named urn:oid: have one.
func assertAttributeElementsBindX500(t *testing.T, el *etree.Element) {
	t.Helper()

	attributes := el.FindElements("//Attribute")
	require.NotEmpty(t, attributes)

	for _, attribute := range attributes {
		if !strings.HasPrefix(attribute.SelectAttrValue("Name", ""), "urn:oid:") {
			continue
		}

		encoding := attribute.SelectAttr("x500:Encoding")
		require.True(t, encoding != nil, "no x500:Encoding on %s", attribute.SelectAttrValue("Name", ""))
		assert.Equal(t, encoding.Value, X500EncodingLDAP)
		assert.Equal(t, attribute.SelectAttrValue("xmlns:x500", ""), X500AttributeNamespace)
	}
}

func TestSessionAttributesStateX500Encoding(t *testing.T) {
	directory := map[string]string{
		"uid":                    "urn:oid:0.9.2342.19200300.100.1.1",
		"mail":                   "urn:oid:0.9.2342.19200300.100.1.3",
		"eduPersonPrincipalName": "urn:oid:1.3.6.1.4.1.5923.1.1.1.6",
		"sn":                     "urn:oid:2.5.4.4",
		"givenName":              "urn:oid:2.5.4.42",
		"cn":                     "urn:oid:2.5.4.3",
		"displayName":            "urn:oid:2.16.840.1.113730.3.1.241",
		"scopedAffiliation":      "urn:oid:1.3.6.1.4.1.5923.1.1.1.9",
		"eduPersonAffiliation":   "urn:oid:1.3.6.1.4.1.5923.1.1.1.1",
	}

	attributes := sessionAttributes(fullAttributeSession())
	assert.Equal(t, friendlyNames([]AttributeStatement{{Attributes: attributes}}), []string{
		"uid", "mail", "eduPersonPrincipalName", "sn", "givenName", "cn", "displayName", "scopedAffiliation",
		"", "telephoneNumber", "eduPersonAffiliation",
	})

	seen := 0

	for _, attribute := range attributes {
		name, ok := directory[attribute.FriendlyName]
		if !ok {
			continue
		}

		seen++

		assert.Equal(t, attribute.Name, name)
		assert.Equal(t, attribute.NameFormat, AttributeNameFormatURI)
		assert.Equal(t, attribute.Attrs, []xml.Attr{x500EncodingAttr()}, "attribute %s", attribute.FriendlyName)
		require.NotEmpty(t, attribute.Values)

		for _, value := range attribute.Values {
			assert.Equal(t, value.Type, "xs:string")
		}
	}

	assert.Equal(t, seen, len(directory))
}

func TestOnlyDirectoryAttributesStateX500Encoding(t *testing.T) {
	assert.Nil(t, subjectIdentifierAttribute(SubjectIDAttributeName, "alice@example.com").Attrs)
	assert.Nil(t, subjectIdentifierAttribute(PairwiseIDAttributeName, "alice@example.com").Attrs)

	email := service(0, nil, requested("email", basicAttrNameFormat))
	named := requestedNameAttributes(&email, fullAttributeSession())
	require.Len(t, named, 1)
	assert.Nil(t, named[0].Attrs)

	custom := Attribute{Name: "urn:oid:2.5.4.20", NameFormat: uriAttrNameFormat, Values: []AttributeValue{{Type: "xs:string", Value: "+1 555 0100"}}}
	attributes := sessionAttributes(&Session{CustomAttributes: []Attribute{custom}})
	require.Len(t, attributes, 1)
	assert.Equal(t, attributes[0], custom)
	assert.Nil(t, attributes[0].Attrs)
}

func TestAssertionElementBindsX500Prefix(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.IDP.AttributeReleasePolicy = releaseEveryAttribute
	req := attributeReleaseRequest(t, test, "")
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(req, fullAttributeSession()))

	el, err := req.Assertion.Element()
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(el)
	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	var back Assertion

	require.NoError(t, xml.Unmarshal(buf, &back))
	require.Len(t, back.AttributeStatements, 1)
	assertX500Encoded(t, back.AttributeStatements[0].Attributes, 10)
	assertAttributeElementsBindX500(t, el)
}

func TestServeSSOSignedAssertionKeepsX500Encoding(t *testing.T) {
	test := issuanceTestIDP(t)
	test.IDP.AttributeReleasePolicy = releaseEveryAttribute
	issuanceMetadata(test, issuanceUnencrypted)

	session := fullAttributeSession()
	test.IDP.SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session { return session },
	}

	responseEl, _, _ := issuanceSSO(t, test)

	assertionEl, err := findChild(responseEl, samlAssertionNS, "Assertion")
	require.NoError(t, err)
	require.True(t, assertionEl != nil, "the assertion is not sent in plaintext")

	verified, err := verifyEnvelopedSignature(assertionEl, certificateVerificationKeys([]*x509.Certificate{mustParseCertificate(golden.Get(t, "idp_cert.pem"))}), anySignaturePolicy)
	require.NoError(t, err)
	assertAttributeElementsBindX500(t, verified)

	assertion := &Assertion{}
	require.NoError(t, unmarshalElement(verified, assertion))
	require.Len(t, assertion.AttributeStatements, 1)
	assertX500Encoded(t, assertion.AttributeStatements[0].Attributes, 10)
}
