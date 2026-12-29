#!/bin/bash

# function for running a command and printing it
# if command failed, print notification and exit
function run {
	echo "Running: $@"
	"$@"
	local status=$?
	if [ $status -ne 0 ]; then
		echo "Command failed: $@"
		exit $status
	fi
}

# The root package is a facade. Product tests live in the workspace crates, so
# `cargo test` without `--workspace` reports success while running nothing.
echo "Testing workspace with default features"
run cargo test --workspace

echo "Testing the standalone peer-session experiment"
run cargo test --locked --manifest-path tests/peer-session/Cargo.toml

echo "Testing the root facade with each feature individually"
for feature in "rustls-platform-verifier" "webpki-roots" "native-tokio"; do
	echo "Testing getter with feature: $feature"
	run cargo test -p getter --no-default-features --features "$feature"
done

echo "Testing getter-operations with the platform TLS verifier"
run cargo test -p getter-operations --features rustls-platform-verifier

echo "Testing workspace with all features"
run cargo test --workspace --all-features
