#!/bin/bash -e

RUN=""
if [[ $# == 1 ]]; then
  RUN="$1"
fi

cd "$(dirname $0)"

if [[ ! -f "acme/go.mod" ]]; then
  git clone https://github.com/c2fmzq/acme.git
fi
if [[ -n "${ACME_BRANCH}" ]]; then
  (cd acme && git fetch && git switch --detach "${ACME_BRANCH}")
fi
cp -f testdata/Dockerfile-acme-server acme/acme-server/Dockerfile

if [[ ! -f "tlsproxy/Dockerfile" ]]; then
  git clone https://github.com/c2fmzq/tlsproxy.git
fi
if [[ -n "${TLSPROXY_BRANCH}" ]]; then
  (cd tlsproxy && git fetch && git switch --detach "${TLSPROXY_BRANCH}")
fi
# Releases are built with the build tags in their version name, e.g.
# v0.29.0+http2legacy. Use the same tags by default. Set TLSPROXY_BUILD_TAGS
# to an empty string to build without tags.
export TLSPROXY_BUILD_TAGS="${TLSPROXY_BUILD_TAGS-http2legacy}"
echo "BUILD_TAGS='${TLSPROXY_BUILD_TAGS}'" > tlsproxy/version.sh
cp -f testdata/Dockerfile-tlsproxy-example-backend tlsproxy/examples/backend/Dockerfile
docker build -t c2fmzq/tlsproxy:integrationtest ./tlsproxy
# Check that the tlsproxy binary was built with TLSPROXY_BUILD_TAGS.
(
  id=$(docker create c2fmzq/tlsproxy:integrationtest)
  trap "docker rm ${id} > /dev/null" EXIT
  docker cp -q "${id}:/bin/tlsproxy" tlsproxy/tlsproxy.bin
  tags=$(go version -m tlsproxy/tlsproxy.bin | awk '$1 == "build" && $2 ~ /^-tags=/ { sub(/^-tags=/, "", $2); print $2 }')
  rm -f tlsproxy/tlsproxy.bin
  echo "tlsproxy build tags: '${tags}'"
  if [[ "${tags}" != "${TLSPROXY_BUILD_TAGS}" ]]; then
    echo "tlsproxy was built with tags '${tags}', want '${TLSPROXY_BUILD_TAGS}'"
    exit 1
  fi
)

if [[ ! -f "photos/Dockerfile" ]]; then
  git clone https://github.com/c2fmzq/photos.git
fi
if [[ -n "${PHOTOS_BRANCH}" ]]; then
  (cd photos && git fetch && git switch --detach "${PHOTOS_BRANCH}")
fi
docker build -t c2fmzq/c2fmzq-server:integrationtest ./photos

if [[ ! -f "sshterm/build.sh" ]]; then
  git clone https://github.com/c2fmzq/sshterm.git
fi
if [[ -n "${SSHTERM_BRANCH}" ]]; then
  (cd sshterm && git fetch && git switch --detach "${SSHTERM_BRANCH}")
fi
touch sshterm/version.sh
./sshterm/build.sh
docker build -t c2fmzq/sshterm-server:integrationtest ./sshterm

if [[ ! -f "c2fmzq.org/index.html" ]]; then
  git clone https://github.com/c2fmzq/c2FmZQ.github.io.git c2fmzq.org
fi
if [[ -n "${WEBSITE_BRANCH}" ]]; then
  (cd c2fmzq.org && git fetch && git switch --detach "${WEBSITE_BRANCH}")
fi

export CGO_ENABLED=0
(
  cd ./acme/acme-server
  go build -o acme-server .
  rm -rf data
  ./acme-server --data-dir=./data --passphrase=test --bootstrap-self-signed
)
(cd ./healthcheck && go build -o ../acme/acme-server/healthcheck .)
(cd ./mock-oidc-server && go build -o mock-oidc-server .)
(cd ./mock-ssh-server && go build -o mock-ssh-server .)
(cd ./doh-server && go build -o doh-server .)
(cd ./echo-server && go build -o echo-server .)
(cd ./tlsproxy/examples/backend && go build -o backend .)
# tlsproxy's CLI tools, built like the release binaries, with the same tags
# as tlsproxy. The tests run them in the devtests container.
rm -rf ./devtests/bin
(cd ./tlsproxy && go build -tags "${TLSPROXY_BUILD_TAGS}" -o ../devtests/bin/ ./cmd/ssh-cert ./cmd/wssclient)
# The tests need http2legacy for WebSockets over HTTP/2 with Go 1.27.
(cd ./devtests && go test -c -tags http2legacy -o integration-tests .)

docker build -t c2fmzq/acme-server:integrationtest ./acme/acme-server
docker build -t c2fmzq/doh-server:integrationtest ./doh-server
docker build -t c2fmzq/echo-server:integrationtest ./echo-server
docker build -t c2fmzq/mock-oidc-server:integrationtest ./mock-oidc-server
docker build -t c2fmzq/mock-ssh-server:integrationtest ./mock-ssh-server
docker build -t c2fmzq/mock-backend:integrationtest ./tlsproxy/examples/backend
docker build -t c2fmzq/integration-tests:integrationtest ./devtests

# The authorized_keys file of sshterm-server's jump host. The tests write
# their own rules. Until then, nobody can use the jump host. The containers
# run as 1000:1000, which may not be the current user.
rm -rf jump-host
mkdir -m 0777 jump-host
echo "# Written by the tests" > jump-host/authorized_keys

set +e
export TEST_RUN="${RUN}"
docker compose -f ./docker-compose.yaml up \
  --abort-on-container-exit \
  --exit-code-from=devtests
RES=$?
docker compose -f ./docker-compose.yaml rm -f

if [[ $RES == 0 ]]; then
  echo PASS
else
  echo FAIL
  exit 1
fi
