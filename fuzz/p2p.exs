# Auto-discovered by `mix fuzz`, `mix fuzz.cov`, and `mix fuzz.cmin`.
# Loads the 7 Bitcoin P2P decoder targets defined in test/support/p2p_fuzz.ex
# when running outside MIX_ENV=test.
unless Code.ensure_loaded?(Exnode.Test.P2PFuzz.V1Frame) do
  Code.require_file("test/support/p2p_fuzz.ex")
end
