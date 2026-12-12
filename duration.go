package saml

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Duration is a [time.Duration] that uses the xsd:duration format for text
// marshalling and unmarshalling.
type Duration time.Duration

// MarshalText implements the [encoding.TextMarshaler] interface.
func (d Duration) MarshalText() ([]byte, error) {
	if d == 0 {
		return nil, nil
	}

	out := "PT"

	// The magnitude of the least duration is one more than that of the greatest, so it only fits unsigned.
	magnitude := uint64(d) //nolint:gosec // G115: a negative duration wraps, and is negated below.

	if d < 0 {
		magnitude = -magnitude
		out = "-" + out
	}

	h := magnitude / uint64(time.Hour)
	m := magnitude % uint64(time.Hour) / uint64(time.Minute)
	s := magnitude % uint64(time.Minute) / uint64(time.Second)
	ns := magnitude % uint64(time.Second)

	if h > 0 {
		out += fmt.Sprintf("%dH", h)
	}

	if m > 0 {
		out += fmt.Sprintf("%dM", m)
	}

	if s > 0 || ns > 0 {
		out += fmt.Sprintf("%d", s)
		if ns > 0 {
			out += strings.TrimRight(fmt.Sprintf(".%09d", ns), "0")
		}

		out += "S"
	}

	return []byte(out), nil
}

const (
	day   = 24 * time.Hour
	month = 30 * day  // Assumed to be 30 days.
	year  = 365 * day // Assumed to be non-leap year.
)

var (
	durationRegexp     = regexp.MustCompile(`^(-?)P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)D)?(?:T(.+))?$`)
	durationTimeRegexp = regexp.MustCompile(`^(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)(?:\.(\d+))?S)?$`)
)

// xmlWhiteSpace is the white space of XML, which XML Schema collapses in a value of any type but a string, so that
// around the value is not part of it.
const xmlWhiteSpace = " \t\r\n"

// trimXMLSpace returns s without the white space around it.
func trimXMLSpace(s string) string {
	return strings.Trim(s, xmlWhiteSpace)
}

// UnmarshalText implements the [encoding.TextUnmarshaler] interface. White space around the duration is ignored. An
// xsd:duration has no limits, so one that is too long for a Duration is read as the longest there is, and digits of
// the seconds beyond the nanoseconds are dropped.
func (d *Duration) UnmarshalText(text []byte) error {
	if text == nil {
		*d = 0
		return nil
	}

	match := durationRegexp.FindStringSubmatch(trimXMLSpace(string(text)))
	if match == nil || strings.Join(match[2:6], "") == "" {
		return fmt.Errorf("invalid duration (%s)", text)
	}

	var clock [5]string

	if match[5] != "" {
		found := durationTimeRegexp.FindStringSubmatch(match[5])
		if found == nil {
			return fmt.Errorf("invalid duration (%s)", text)
		}

		copy(clock[:], found)
	}

	// The limit is the magnitude of the least duration, or of the greatest.
	limit := uint64(math.MaxInt64)
	if match[1] == "-" {
		limit++
	}

	var magnitude uint64

	for _, component := range []struct {
		digits string
		unit   uint64
	}{
		{match[2], uint64(year)},
		{match[3], uint64(month)},
		{match[4], uint64(day)},
		{clock[1], uint64(time.Hour)},
		{clock[2], uint64(time.Minute)},
		{clock[3], uint64(time.Second)},
		{(clock[4] + "000000000")[:9], uint64(time.Nanosecond)},
	} {
		if component.digits == "" {
			continue
		}

		// The digits are known to be digits, so the only error is that the number is out of range.
		n, err := strconv.ParseUint(component.digits, 10, 64)
		if err != nil || n > (limit-magnitude)/component.unit {
			magnitude = limit

			break
		}

		magnitude += n * component.unit
	}

	if match[1] == "-" {
		magnitude = -magnitude
	}

	*d = Duration(magnitude) //nolint:gosec // G115: the magnitude is limited above, and wraps to the negative as it is meant to.

	return nil
}

// XSDDuration is an xsd:duration kept in its original lexical form, so that calendar components such as
// months survive parsing and emission, without the white space around it. The empty value means the duration is absent.
type XSDDuration string

// MarshalXMLAttr implements the [xml.MarshalerAttr] interface. The attribute is omitted if the value is empty.
func (d XSDDuration) MarshalXMLAttr(name xml.Name) (xml.Attr, error) {
	if d == "" {
		return xml.Attr{}, nil
	}

	return xml.Attr{Name: name, Value: string(d)}, nil
}

// UnmarshalText implements the [encoding.TextUnmarshaler] interface.
func (d *XSDDuration) UnmarshalText(text []byte) error {
	if err := new(Duration).UnmarshalText([]byte(string(text))); err != nil {
		return err
	}

	*d = XSDDuration(trimXMLSpace(string(text)))

	return nil
}

// UnmarshalJSON implements the [json.Unmarshaler] interface. It also accepts the number of nanoseconds written
// when this field was a [time.Duration], where zero means the duration is absent.
func (d *XSDDuration) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err == nil {
		if text == "" {
			*d = ""
			return nil
		}

		return d.UnmarshalText([]byte(text))
	}

	var nanoseconds int64
	if err := json.Unmarshal(data, &nanoseconds); err != nil {
		return err
	}

	out, err := Duration(nanoseconds).MarshalText()
	if err != nil {
		return err
	}

	*d = XSDDuration(out)

	return nil
}
