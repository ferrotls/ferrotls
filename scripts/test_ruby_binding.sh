#!/usr/bin/env bash
# Ruby binding test (Fiddle; Ruby 3.1+).
set -u
. "$(dirname "$0")/_binding_env.sh"
ruby bindings/ruby/test/test_ferrotls.rb
ruby bindings/ruby/test/test_dtls.rb
ruby bindings/ruby/test/test_ca_sni.rb
ruby bindings/ruby/test/test_net.rb
