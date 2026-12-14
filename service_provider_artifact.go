package saml

import (
	"context"
	"errors"
	"fmt"

	"github.com/beevik/etree"
)

// receivedArtifact is an artifact that the service provider received, and where to resolve it.
type receivedArtifact struct {
	Artifact

	// location is the URL of the ArtifactResolutionService that the EndpointIndex names.
	location string
}

// receiveArtifact parses artifactID, the value of a SAMLart parameter, and finds where to resolve it in IDPMetadata. An
// artifact comes from the browser and nothing authenticates it, so that one which the identity provider can't have
// issued doesn't make the service provider send it a signed request.
//
// SAMLBind §3.6.4.2 has the receiver determine whether the SourceID belongs to an issuer it knows, and obtain the
// location to resolve the artifact at with the EndpointIndex, which is the index of an ArtifactResolutionService
// (SAMLProf §5.5). There is no other endpoint to fall back to, as an index is what tells them apart.
func (sp *ServiceProvider) receiveArtifact(artifactID string) (receivedArtifact, error) {
	var received receivedArtifact

	artifact, err := ParseArtifact(artifactID)
	if err != nil {
		return received, responseFailure(ErrMalformedRequest, err)
	}

	sourceID := ArtifactSourceID(sp.IDPMetadata.EntityID)
	if sp.IDPArtifactSourceID != nil {
		sourceID = *sp.IDPArtifactSourceID
	}

	if artifact.SourceID != sourceID {
		return received, responseFailure(ErrIssuerMismatch,
			fmt.Errorf("the SourceID %x of the artifact is not %x, that of the identity provider", artifact.SourceID, sourceID))
	}

	for _, descriptor := range sp.IDPMetadata.IDPSSODescriptors {
		for _, service := range descriptor.ArtifactResolutionServices {
			if service.Binding != SOAPBinding || service.Index != int(artifact.EndpointIndex) {
				continue
			}

			if err = sp.checkArtifactResolutionLocation(service.Location); err != nil {
				return received, responseFailure(ErrArtifactResolution, err)
			}

			return receivedArtifact{Artifact: artifact, location: service.Location}, nil
		}
	}

	return received, responseFailure(ErrArtifactResolution,
		fmt.Errorf("the metadata of the identity provider has no ArtifactResolutionService with the index %d for the binding %s",
			artifact.EndpointIndex, SOAPBinding))
}

// checkArtifactResolutionLocation returns an error that wraps ErrInsecureEndpoint unless location is an absolute https
// URL, or an http URL that is on a loopback host or that AllowInsecureArtifactResolution allows.
func (sp *ServiceProvider) checkArtifactResolutionLocation(location string) error {
	if isSecureEndpointLocation(location) || sp.AllowInsecureArtifactResolution && endpointScheme(location) == "http" {
		return nil
	}

	return fmt.Errorf("cannot resolve an artifact at %q: %w", location, ErrInsecureEndpoint)
}

// artifactReplayStore returns the ReplayStore of the service provider, or a MemoryReplayStore for artifacts alone when
// it has none, which is made on first use. Anyone can make up an artifact, so they can fill the store that they are
// recorded in, and then no artifact can be resolved until the first of them expires. An assertion is only recorded once
// the identity provider is known to have issued it, so those that come by another binding are still accepted.
func (sp *ServiceProvider) artifactReplayStore() ReplayStore {
	if sp.ReplayStore != nil {
		return sp.ReplayStore
	}

	return defaultReplayStore{store: loadDefaultReplayStore(&sp.defaultArtifactReplayStore), clock: sp.Clock}
}

// consumeArtifact records artifact in store, and returns ErrReplayed if it was recorded before. SAMLBind §3.6.5.2
// recommends that the receiver enforces a single use too, and that an artifact which could not be resolved is blocked,
// so it must be called before the artifact is resolved. The EndpointIndex makes no difference, as it doesn't say which
// message the artifact stands for.
//
// The artifact doesn't say when it was issued. It was before now, and so was the message it stands for, which is
// refused for its age once MaxIssueDelay has passed. So there is no use in the artifact after that.
func (sp *ServiceProvider) consumeArtifact(ctx context.Context, store ReplayStore, artifact Artifact) error {
	return consumeMessage(ctx, store, sp.Clock, sp.clockSkew(), replayKindArtifact, firstSet(sp.EntityID, sp.MetadataURL.String()),
		string(artifact.SourceID[:]), string(artifact.MessageHandle[:]), sp.now().Add(sp.maxIssueDelay()))
}

// soapArtifactResponse returns the ArtifactResponse in envelope, the SOAP envelope that answers an ArtifactResolve. The
// body must hold nothing else (SAMLBind §3.2.2.1). A header block that is for this recipient and must be understood is
// an error, as none is, and the message must then not be processed (SOAP 1.1 §4.2.3).
func soapArtifactResponse(envelope *etree.Element) (*etree.Element, error) {
	if envelope.NamespaceURI() != soapEnvelopeNS || envelope.Tag != "Envelope" {
		return nil, errors.New("expected a SOAP Envelope")
	}

	headerEls, err := findChildren(envelope, soapEnvelopeNS, "Header")
	if err != nil {
		return nil, err
	}

	for _, headerEl := range headerEls {
		for _, blockEl := range headerEl.ChildElements() {
			if soapHeaderMustBeUnderstood(blockEl, nil) {
				return nil, fmt.Errorf("%w: %s", errSOAPMustUnderstand, blockEl.FullTag())
			}
		}
	}

	bodyEl, err := findOneChild(envelope, soapEnvelopeNS, "Body")
	if err != nil {
		return nil, err
	}

	if len(bodyEl.ChildElements()) != 1 {
		return nil, errSOAPBodyChildren
	}

	return findOneChild(bodyEl, samlProtocolNS, "ArtifactResponse")
}
