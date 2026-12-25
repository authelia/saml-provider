# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: BSD-2-Clause

# The context is testdata/interop, which has the keys.
FROM tomcat:10.1.63-jdk21-temurin-noble@sha256:4597a211f063fd6a0610557e2a23e138d3d10896e8082c048330c6588d2ab85d

ARG VERSION=5.3.0
ARG SHA256=ab24334cddbd155f72af1ec8d5285f9cdcf092da4228c46504a585759dea1468
ARG DOWNLOADS=https://shibboleth.net/downloads/identity-provider

# A release that isn't the latest any more moves to the archive.
RUN archive="shibboleth-identity-provider-${VERSION}.tar.gz" \
      && { curl -fsSLo /tmp/idp.tar.gz "${DOWNLOADS}/${VERSION}/${archive}" \
           || curl -fsSLo /tmp/idp.tar.gz "${DOWNLOADS}/archive/${VERSION}/${archive}"; } \
      && echo "${SHA256}  /tmp/idp.tar.gz" | sha256sum -c \
      && mkdir /tmp/idp \
      && tar -xzf /tmp/idp.tar.gz -C /tmp/idp --strip-components=1 \
      && /tmp/idp/bin/install.sh --targetDir /opt/shibboleth-idp --hostName 127.0.0.1 --scope example.com \
           --entityID https://shibboleth-idp.example.org/idp --noPrompt \
      && rm -rf /tmp/idp /tmp/idp.tar.gz

COPY live/shibboleth/idp/conf /opt/shibboleth-idp/conf
COPY live/shibboleth/idp/idp-metadata.xml /opt/shibboleth-idp/metadata/idp-metadata.xml
COPY live/shibboleth/idp/upload /opt/upload
COPY keys/idp-signing-rsa.key keys/idp-signing-rsa.crt keys/idp-rsa.key keys/idp-rsa.crt keys/idp-ec.key keys/idp-ec.crt /opt/shibboleth-idp/credentials/

# The password of alice is alice. The metadata of a service provider is put in /metadata, which is only for tests.
RUN cd /opt/shibboleth-idp \
      && cat conf/interop.append >> conf/idp.properties && rm conf/interop.append \
      && printf 'idp.persistentId.salt = not-a-secret-of-anybody\n' >> credentials/secrets.properties \
      && printf 'alice:{SHA}%s\n' "$(printf alice | openssl dgst -sha1 -binary | base64)" > credentials/users.htpasswd \
      && for name in idp-signing-rsa idp-rsa idp-ec; do \
           sed -i "s|@${name}@|$(grep -v CERTIFICATE "credentials/${name}.crt" | tr -d '\n')|" metadata/idp-metadata.xml; \
         done \
      && mkdir -p edit-webapp/WEB-INF \
      && sed 's/__Host-JSESSIONID/JSESSIONID/; s|<secure>true</secure>|<secure>false</secure>|' dist/webapp/WEB-INF/web.xml > edit-webapp/WEB-INF/web.xml \
      && bin/build.sh \
      && mkdir -p metadata/local/WEB-INF "${CATALINA_HOME}/conf/Catalina/localhost" \
      && cp /opt/upload/web.xml metadata/local/WEB-INF/web.xml \
      && printf '<Context docBase="/opt/shibboleth-idp/war/idp.war" unpackWAR="false"/>' > "${CATALINA_HOME}/conf/Catalina/localhost/idp.xml" \
      && printf '<Context docBase="/opt/shibboleth-idp/metadata/local"/>' > "${CATALINA_HOME}/conf/Catalina/localhost/metadata.xml"

EXPOSE 8080
