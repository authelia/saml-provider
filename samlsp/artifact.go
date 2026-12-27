// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"fmt"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// receivedArtifact is an artifact that the service provider received, and where to resolve it.
type receivedArtifact struct {
	saml.Artifact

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
//
// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: the artifact, which is untrusted, only selects one of the endpoints in the
// metadata, so it can't make the service provider send a request anywhere else.
func (sp *Provider) receiveArtifact(ctx context.Context, artifactID string) (receivedArtifact, error) {
	var received receivedArtifact

	artifact, err := saml.ParseArtifact(artifactID)
	if err != nil {
		return received, responseFailure(saml.ErrMalformedRequest, err)
	}

	sourceID := saml.ArtifactSourceID(sp.metadata.EntityID)
	if sp.Config.GetIDPArtifactSourceID(ctx) != nil {
		sourceID = *sp.Config.GetIDPArtifactSourceID(ctx)
	}

	if artifact.SourceID != sourceID {
		return received, responseFailure(saml.ErrIssuerMismatch,
			fmt.Errorf("the SourceID %x of the artifact is not %x, that of the identity provider", artifact.SourceID, sourceID))
	}

	for _, descriptor := range sp.metadata.IDPSSODescriptors {
		for _, service := range descriptor.ArtifactResolutionServices {
			if service.Binding != saml.SOAPBinding || service.Index != int(artifact.EndpointIndex) {
				continue
			}

			if err = sp.checkArtifactResolutionLocation(ctx, service.Location); err != nil {
				return received, responseFailure(saml.ErrArtifactResolution, err)
			}

			return receivedArtifact{Artifact: artifact, location: service.Location}, nil
		}
	}

	return received, responseFailure(saml.ErrArtifactResolution,
		fmt.Errorf("the metadata of the identity provider has no ArtifactResolutionService with the index %d for the binding %s",
			artifact.EndpointIndex, saml.SOAPBinding))
}

// checkArtifactResolutionLocation returns an error that wraps ErrInsecureEndpoint unless location is an absolute https
// URL, or an http URL that is on a loopback host or that AllowInsecureArtifactResolution allows.
//
// ASVS v5.0.0-12.3.1: an outbound connection must use TLS, unless AllowInsecureArtifactResolution is set. Only a
// loopback host is exempt.
func (sp *Provider) checkArtifactResolutionLocation(ctx context.Context, location string) error {
	if samlcore.IsSecureEndpointLocation(location) || sp.Config.GetAllowInsecureArtifactResolution(ctx) && samlcore.EndpointScheme(location) == "http" {
		return nil
	}

	return fmt.Errorf("cannot resolve an artifact at %q: %w", location, saml.ErrInsecureEndpoint)
}

// artifactReplayStore returns the ReplayStore that artifacts are recorded in, or one that fails if the Store has none.
func (sp *Provider) artifactReplayStore(ctx context.Context) saml.ReplayStore {
	return sp.storeWithClock(ctx, sp.Store.GetArtifactReplayStore(ctx))
}

// consumeArtifact records artifact in store, and returns ErrReplayed if it was recorded before. SAMLBind §3.6.5.2
// recommends that the receiver enforces a single use too, and that an artifact which could not be resolved is blocked,
// so it must be called before the artifact is resolved. The EndpointIndex makes no difference, as it doesn't say which
// message the artifact stands for.
//
// The artifact doesn't say when it was issued. It was before now, and so was the message it stands for, which is
// refused for its age once MaxIssueDelay has passed. So there is no use in the artifact after that.
//
// ASVS v5.0.0-6.8.3: an artifact is used only once within the time that its assertion is valid.
func (sp *Provider) consumeArtifact(ctx context.Context, store saml.ReplayStore, artifact saml.Artifact) error {
	return samlcore.ConsumeMessage(ctx, store, sp.Config.GetClock(ctx), sp.clockSkew(ctx), samlcore.ReplayKindArtifact, samlcore.FirstSet(sp.Config.GetEntityID(ctx), samlcore.UrlString(sp.Config.GetMetadataURL(ctx))),
		string(artifact.SourceID[:]), string(artifact.MessageHandle[:]), sp.now(ctx).Add(sp.maxIssueDelay(ctx)))
}
