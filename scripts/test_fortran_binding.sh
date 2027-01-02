#!/usr/bin/env bash
# fortran binding test (STATUS: written, untested until run on a machine with the toolchain).
set -u
. "$(dirname "$0")/_binding_env.sh"
gfortran -o "$W/ft_test" bindings/fortran/ferrotls.f90 bindings/fortran/test_ferrotls.f90 -L target/release -lferrotls -Wl,-rpath,"$ROOT/target/release" && "$W/ft_test"
