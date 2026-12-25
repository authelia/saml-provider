# Live interop tests

The tests in `internal/interop` whose name starts with `TestInteropLive` log in to and out of real servers of other
implementations, with this library in both roles. The browser is part of the test, and so is the other side: the service
providers and the identity provider of the tests are at `example.com`, and exist only inside the test. The tests set up
everything they need through the API of the server, and replace what an earlier run left, so they can be run again.

They need a server, so `go test ./...` skips them. What they found is in `docs/interop`, on a page for each product.

## With a script

Each product has a script. It needs Docker, curl and Go, and nothing else.

```sh
testdata/interop/live/keycloak.sh start
testdata/interop/live/keycloak.sh test
testdata/interop/live/keycloak.sh stop
```

- `start` starts the version that the page in `docs/interop` is about, and waits until it is ready.
- `test` runs the tests of the product. What follows is for `go test`, such as `test -v`.
- `stop` removes the containers that `start` made, with their data.

Everything listens on 127.0.0.1. The passwords are in the scripts, so don't use these servers for anything else.

To run two at a time, give each a name and a port, the same for all three commands:

```sh
export SAML_INTEROP_NAME=saml-interop-second SAML_INTEROP_PORT=18090
```

## By hand

Name the server in the variable of its product, and run the tests:

```sh
SAML_INTEROP_KEYCLOAK=http://127.0.0.1:18080 go test -count=1 -v -run '^TestInteropLiveKeycloak' ./internal/interop
```

**Only use a server that is for testing.** The tests sign in as its administrator, and create and delete things on it.

## Variables

| Variable | What it is |
|:--|:--|
| `SAML_INTEROP_<PRODUCT>` | The base URL of the server, such as `SAML_INTEROP_KEYCLOAK`. The tests of a product without one are skipped. |
| `SAML_INTEROP_HOST` | An address of this machine that the server can reach, for the messages it sends without the browser: artifacts and logout over SOAP. The tests listen on it, on a free port. The default is `172.17.0.1`, the bridge of Docker on Linux. A firewall must let the containers in. |
| `SAML_INTEROP_CAPTURE` | The absolute path of a directory in which to keep the messages and metadata that the other side sent, in a directory for each test. |

## Products

### Keycloak

`keycloak.sh` starts Keycloak 26.8.4 in development mode on port 18080, which takes a few seconds. The variable is
`SAML_INTEROP_KEYCLOAK`. The administrator must be `admin` with the password `admin`. The tests make realms whose names
start with `interop-`, and replace any that have those names.

### SimpleSAMLphp

`simplesamlphp.sh` builds an image with SimpleSAMLphp 2.5.6, from the release and the official image of PHP, and starts it on port 18081. The
build downloads both. The variable is `SAML_INTEROP_SIMPLESAMLPHP`, without the path `/simplesaml`. SimpleSAMLphp is configured
with PHP files and has no API for them, so `simplesamlphp/interop.php` adds one to the image. It has no authentication, and whoever reaches
it can change the configuration, so the image is for these tests only, and they need it: another installation doesn't do. Each test replaces
the whole configuration, so run one at a time.

### WSO2 Identity Server

`wso2.sh` starts WSO2 Identity Server 7.3.0 on port 19443, with a certificate that it signed itself, which takes about 20 seconds. The
variable is `SAML_INTEROP_WSO2`, and has to be the URL that the server has in its own metadata, such as `https://localhost:9443`. The
administrator must be `admin` with the password `admin`. The tests make a user `alice`, and applications and a connection whose names
start with `wso2-`, and replace any that have those names.

### Shibboleth

`shibboleth.sh` builds an image of Shibboleth IdP 5.3.0 and one of Shibboleth SP 3.6.1, as there are no official ones, which
takes a few minutes the first time and downloads both. It starts them on the ports 18082 and 18083. `SAML_INTEROP_PORT`
can't change those, as the metadata has them. The variables are `SAML_INTEROP_SHIBBOLETH_IDP` and
`SAML_INTEROP_SHIBBOLETH_SP`, and the tests of one run without the other. The tests register themselves by writing their
metadata to `/metadata/` on the server, and use a new entity ID each time, except for a few that `shibboleth2.xml` names.

### authentik

`authentik.sh` starts authentik 2026.11.1 with its worker and a PostgreSQL database, in a network of their own, on port
19000. That takes about a minute. The variable is `SAML_INTEROP_AUTHENTIK`, and `SAML_INTEROP_AUTHENTIK_TOKEN` is an API
token of an administrator, by default `interop-token`. The tests make providers, applications and sources whose names
start with `ak-`, certificates and mappings whose names start with `interop ` or `ak-`, and a user `alice`, and replace any that
have those names. The worker sends the logout of the back channel, so the containers have to reach `SAML_INTEROP_HOST`.

### crewjam/saml

`crewjam.sh` builds an image of gosamldev, the test server in the repository of crewjam/saml, at a fixed commit, and
starts it on port 18084. The build downloads the source and its dependencies, and takes about a minute the first time.
The variable is `SAML_INTEROP_CREWJAM`. The server only connects to public addresses, which the tests aren't at, so the
image has that check taken out. Another server has to have that as well for the tests with HTTP-Artifact and SOAP, so
don't use <https://gosaml.dev>. Each test makes an identity provider or a service provider of its own through the API,
and deletes it afterwards.

## Adding a product

Write `<product>.sh` in the same way as `keycloak.sh`: it names the product and the image, starts the containers with
the name `$NAME` or one that starts with it, and the label `$LABEL`, and leaves the rest to `common.sh`. Name the tests
`TestInteropLive<Product>`, and start them with `liveServer`, which skips them if there is no server.
