#!/usr/bin/env bash
# csharp binding test (STATUS: written, untested until run on a machine with the toolchain).
set -u
. "$(dirname "$0")/_binding_env.sh"
dotnet run --project bindings/csharp/FerroTls.Tests -c Release
