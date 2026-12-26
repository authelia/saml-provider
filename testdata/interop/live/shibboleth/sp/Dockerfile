# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: BSD-2-Clause

# The context is testdata/interop, which has the keys.
FROM rockylinux/rockylinux:9.9-minimal@sha256:96aef88435673089451d3ca68780d3f68936f19a03b15b685bff54e55b6ef3a5

ARG VERSION=3.6.1-1.el9

COPY live/shibboleth/sp/shibboleth.repo /etc/yum.repos.d/shibboleth.repo

RUN microdnf -y install httpd "shibboleth-${VERSION}" \
      && microdnf clean all \
      && rm -f /etc/httpd/conf.d/welcome.conf \
      && mkdir -p /srv/metadata /var/lock/dav \
      && chown apache:apache /srv/metadata /var/lock/dav

COPY live/shibboleth/sp/shibboleth2.xml keys/sp-rsa.key keys/sp-rsa.crt keys/sp-ec.key keys/sp-ec.crt /etc/shibboleth/
COPY live/shibboleth/sp/interop.conf /etc/httpd/conf.d/interop.conf
COPY --chmod=755 live/shibboleth/sp/session.cgi /var/www/cgi-bin/session
COPY --chmod=755 live/shibboleth/sp/start.sh /usr/local/bin/start.sh

RUN chown shibd:shibd /etc/shibboleth/*.key \
      && sed -i 's#^</Attributes>#<Attribute name="urn:oid:0.9.2342.19200300.100.1.3" id="mail"/><Attribute name="urn:oid:2.5.4.42" id="givenName"/><Attribute name="urn:oid:2.5.4.4" id="sn"/></Attributes>#' /etc/shibboleth/attribute-map.xml \
      && sed -i 's/^#\(log4j.category.OpenSAML.MessageDecoder\|log4j.category.OpenSAML.MessageEncoder\)/\1/' /etc/shibboleth/shibd.logger

EXPOSE 80
CMD ["/usr/local/bin/start.sh"]
