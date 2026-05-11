#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

cargo test
cargo run -- validate-fixtures --out target/public-demo

printf '\nPublic demo evidence written to target/public-demo\n'
