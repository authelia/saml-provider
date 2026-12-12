package saml

import (
	"encoding/xml"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SAMLCore §2.4.1.2 and §1.3.3: the times of a SubjectConfirmationData are written alike, in UTC with no time zone.
func TestSubjectConfirmationDataTimes(t *testing.T) {
	var data SubjectConfirmationData

	require.NoError(t, xml.Unmarshal([]byte(`<SubjectConfirmationData NotBefore="2030-01-02T03:04:05" NotOnOrAfter="2030-01-02T03:09:05"/>`), &data))
	assert.True(t, time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC).Equal(data.NotBefore))
	assert.True(t, time.Date(2030, 1, 2, 3, 9, 5, 0, time.UTC).Equal(data.NotOnOrAfter))

	data.NotBefore = time.Date(2030, 1, 2, 4, 4, 5, 123456789, time.FixedZone("", 3600))

	buf, err := xml.Marshal(&data)
	require.NoError(t, err)
	assert.Equal(t, `<SubjectConfirmationData NotBefore="2030-01-02T03:04:05.123Z" NotOnOrAfter="2030-01-02T03:09:05Z"></SubjectConfirmationData>`, string(buf))
}

// An optional attribute that isn't set is left out, as it is by Element.
func TestMarshalOmitsUnsetAttributes(t *testing.T) {
	buf, err := xml.Marshal(&SubjectConfirmationData{})
	require.NoError(t, err)
	assert.Equal(t, `<SubjectConfirmationData></SubjectConfirmationData>`, string(buf))

	buf, err = xml.Marshal(&Conditions{})
	require.NoError(t, err)
	assert.Equal(t, `<Conditions></Conditions>`, string(buf))

	// SAMLCore §3.7.1: the NotOnOrAfter of a LogoutRequest is optional.
	buf, err = xml.Marshal(&LogoutRequest{ID: "id", IssueInstant: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)})
	require.NoError(t, err)
	assert.Contains(t, string(buf), `IssueInstant="2030-01-02T03:04:05Z"`)
	assert.NotContains(t, string(buf), "NotOnOrAfter")

	var request LogoutRequest

	require.NoError(t, xml.Unmarshal(buf, &request))
	assert.Nil(t, request.NotOnOrAfter)
}
