package saml

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"sort"
	"time"
)

// LogoutOutcome is the result of the LogoutRequest sent to one participant of a logout.
type LogoutOutcome string

const (
	// LogoutOutcomePending means no result is known yet.
	LogoutOutcomePending LogoutOutcome = ""

	// LogoutOutcomeSuccess means the service provider reported that it ended the session.
	LogoutOutcomeSuccess LogoutOutcome = "success"

	// LogoutOutcomeFailed means the service provider reported a failure, or the request could not be completed.
	LogoutOutcomeFailed LogoutOutcome = "failed"

	// LogoutOutcomeSkipped means no LogoutRequest was sent to the service provider.
	LogoutOutcomeSkipped LogoutOutcome = "skipped"
)

// LogoutParticipant is one LogoutRequest of a logout: a service provider and the NameID it was given.
type LogoutParticipant struct {
	ServiceProviderEntityID string
	NameID                  NameID
	SessionIndexes          []string
	Outcome                 LogoutOutcome

	// NameIDEncrypted is whether the LogoutRequest identifies the principal with an EncryptedID, because the
	// NameID was asserted to the service provider as one. A service provider that can no longer be encrypted to
	// is Skipped.
	NameIDEncrypted bool

	// Reason is a status code or error, for the application. It is never sent to a service provider.
	Reason string

	// RequestID is the ID of the LogoutRequest to the participant that is outstanding, and empty when none is. A
	// LogoutResponse is the answer of the participant whose RequestID is its InResponseTo. In a sequential logout at
	// most one participant has one; in a parallel logout every participant sent a request on the front channel has
	// one until it answers or the logout is finished.
	RequestID string
}

// LogoutOrigin is the service provider whose LogoutRequest started a logout.
type LogoutOrigin struct {
	ServiceProviderEntityID string
	RequestID               string
	SLOEndpoint             Endpoint
	RelayState              string
}

// LogoutState is the state of a logout that is spread over several browser requests.
type LogoutState struct {
	ID           string
	ExpireTime   time.Time
	Participants []LogoutParticipant

	// Revision is incremented by the identity provider before each SaveLogoutState, which stores the state only if
	// it replaces the previous revision, so that two requests which loaded the same revision can't both advance it.
	Revision uint64

	// Parallel is set for a logout whose participants were all sent their LogoutRequest at once, through a
	// ParallelLogoutHandler, and which FinishParallelLogout finishes.
	Parallel bool

	// Finished is set when the logout is finished, before the state is deleted, so that a copy that is left because
	// it could not be deleted is never finished again.
	Finished bool

	// SessionTerminated is set when every session of the logout was ended at the identity provider, including with
	// ErrPartialLogout.
	SessionTerminated bool

	// PartialLogout is set when TerminateSession returned ErrPartialLogout: the session at the identity provider was
	// ended, but the application knows of something else that is still logged in. It says nothing of the
	// participants, whose outcomes are in Participants.
	PartialLogout bool

	// ReturnURL is set for a logout that the identity provider initiated.
	ReturnURL string

	// Origin is set for a logout that a service provider initiated.
	Origin *LogoutOrigin
}

// ErrLogoutStateConflict is wrapped by the error of LogoutStateProvider.SaveLogoutState when the stored state is not
// the revision that state follows, as another request has advanced, finished or abandoned the logout.
var ErrLogoutStateConflict = errors.New("the logout state was changed by another request")

// LogoutStateProvider stores the LogoutState of logouts in progress. It is set in
// IdentityProviderStore.LogoutStateProvider.
type LogoutStateProvider interface {
	// SaveLogoutState stores state under state.ID if, and only if, the stored state has Revision state.Revision-1, or
	// no state is stored and state.Revision is 1. Otherwise it stores nothing and returns an error that wraps
	// ErrLogoutStateConflict. The comparison and the store must be atomic with respect to other calls with the same
	// ID, such as with a conditional write, as concurrent requests of one logout rely on it to make each step once.
	SaveLogoutState(ctx context.Context, state *LogoutState) error

	// LoadLogoutState returns os.ErrNotExist if there is no state with the ID.
	LoadLogoutState(ctx context.Context, id string) (*LogoutState, error)

	// DeleteLogoutState removes the state with the ID.
	DeleteLogoutState(ctx context.Context, id string) error
}

// LogoutResult is the outcome of a logout which StartLogout began. Partial is the aggregate an application should
// use to tell the user whether the logout was complete: no single field says so on its own.
type LogoutResult struct {
	// StateID is the ID of the LogoutState of the logout, which is the RelayState of its LogoutRequests.
	StateID string

	// ReturnURL is the return URL that StartLogout was given.
	ReturnURL string

	// SessionTerminated is set when the session at the identity provider was ended.
	SessionTerminated bool

	// SessionPartialLogout is set when TerminateSession returned ErrPartialLogout. It is false when the session was
	// ended cleanly, even if a participant was left logged in, so it is not by itself a sign of success.
	SessionPartialLogout bool

	// Participants is the outcome of each LogoutRequest of the logout (SAMLProfiles §4.4.3.2).
	Participants []LogoutParticipant
}

// Partial reports whether anything was left logged in: the session, or any participant that didn't succeed. It is
// the aggregate of every other field, and is what an application should use to report the result of a logout.
func (r *LogoutResult) Partial() bool {
	if !r.SessionTerminated || r.SessionPartialLogout {
		return true
	}

	for _, participant := range r.Participants {
		if participant.Outcome != LogoutOutcomeSuccess {
			return true
		}
	}

	return false
}

// LogoutResultHandler is set in IdentityProviderConfig.LogoutResultHandler. It completes the HTTP request at the end of a
// logout which StartLogout began. Without it the browser is redirected to the return URL.
type LogoutResultHandler interface {
	FinishLogout(ctx context.Context, w http.ResponseWriter, r *http.Request, result *LogoutResult)
}

func (idp *IdentityProvider) logoutStateLifetime(ctx context.Context) time.Duration {
	if idp.Config.GetLogoutStateLifetime(ctx) > 0 {
		return idp.Config.GetLogoutStateLifetime(ctx)
	}

	return 5 * time.Minute
}

type logoutGroupKey struct {
	entityID        string
	value           string
	format          string
	nameQualifier   string
	spNameQualifier string
}

// newLogoutState groups the participants into one LogoutParticipant for each service provider and NameID, ordered by
// the earliest IssueInstant of each group, leaving out the service provider with the excludeEntityID.
func newLogoutState(ctx context.Context, idp *IdentityProvider, participants []SessionParticipant, excludeEntityID string) *LogoutState {
	sorted := make([]SessionParticipant, 0, len(participants))

	for _, participant := range participants {
		if excludeEntityID != "" && participant.ServiceProviderEntityID == excludeEntityID {
			continue
		}

		sorted = append(sorted, participant)
	}

	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].IssueInstant.Before(sorted[j].IssueInstant)
	})

	state := &LogoutState{
		ID:         base64.RawURLEncoding.EncodeToString(randomBytes(32)),
		ExpireTime: idp.now(ctx).Add(idp.logoutStateLifetime(ctx)),
	}

	index := map[logoutGroupKey]int{}

	// A group with a member that was given no SessionIndex is sent no SessionIndexes, as a request that lists them
	// would leave that member's session alive (SAMLCore §3.7.3.2).
	unindexed := map[int]bool{}

	for _, participant := range sorted {
		key := logoutGroupKey{
			entityID:        participant.ServiceProviderEntityID,
			value:           participant.NameID.Value,
			format:          participant.NameID.Format,
			nameQualifier:   participant.NameID.NameQualifier,
			spNameQualifier: participant.NameID.SPNameQualifier,
		}

		i, ok := index[key]
		if !ok {
			i = len(state.Participants)
			index[key] = i

			state.Participants = append(state.Participants, LogoutParticipant{
				ServiceProviderEntityID: participant.ServiceProviderEntityID,
				NameID:                  participant.NameID,
			})
		}

		group := &state.Participants[i]

		// The NameID is one that was kept from intermediaries, if it ever was.
		group.NameIDEncrypted = group.NameIDEncrypted || participant.NameIDEncrypted

		if participant.SessionIndex == "" {
			unindexed[i], group.SessionIndexes = true, nil

			continue
		}

		if !unindexed[i] && !slices.Contains(group.SessionIndexes, participant.SessionIndex) {
			group.SessionIndexes = append(group.SessionIndexes, participant.SessionIndex)
		}
	}

	return state
}

func (s *LogoutState) result() *LogoutResult {
	return &LogoutResult{
		StateID:              s.ID,
		ReturnURL:            s.ReturnURL,
		SessionTerminated:    s.SessionTerminated,
		SessionPartialLogout: s.PartialLogout,
		Participants:         s.Participants,
	}
}

// status returns the status of the LogoutResponse to the service provider that started the logout: Responder if the
// session was not ended, and otherwise Success, with a PartialLogout second-level status if anything was left logged
// in (SAMLCore §3.7.3.2).
func (s *LogoutState) status() Status {
	switch {
	case !s.SessionTerminated:
		return Status{StatusCode: StatusCode{Value: StatusResponder}}
	case s.result().Partial():
		return Status{StatusCode: StatusCode{Value: StatusSuccess, StatusCode: &StatusCode{Value: StatusPartialLogout}}}
	default:
		return Status{StatusCode: StatusCode{Value: StatusSuccess}}
	}
}

// awaiting returns the index of the pending participant whose outstanding LogoutRequest has the ID, or -1. An empty ID
// is never outstanding, so that a response which omits InResponseTo matches nobody.
func (s *LogoutState) awaiting(requestID string) int {
	if requestID == "" {
		return -1
	}

	for i := range s.Participants {
		if s.Participants[i].Outcome == LogoutOutcomePending && s.Participants[i].RequestID == requestID {
			return i
		}
	}

	return -1
}

// outstanding reports whether any participant has an outstanding LogoutRequest.
func (s *LogoutState) outstanding() bool {
	for i := range s.Participants {
		if s.Participants[i].Outcome == LogoutOutcomePending && s.Participants[i].RequestID != "" {
			return true
		}
	}

	return false
}

// clearRequests clears the outstanding request of every participant, so that no response is correlated any more.
func (s *LogoutState) clearRequests() {
	for i := range s.Participants {
		s.Participants[i].RequestID = ""
	}
}
