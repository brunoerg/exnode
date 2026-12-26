# Tests against bitcoind (tag :interop) need the pinned build in
# vendor/bitcoin/build/bin; without it they are skipped, not failed.
exclude =
  if Exnode.Test.Bitcoind.available?() do
    []
  else
    IO.puts("bitcoind not built (vendor/bitcoin/build/bin): skipping :interop tests")
    [:interop]
  end

# The tests' HTTP client (:httpc). Mix drops OTP applications the project does
# not list from the code path, unless something was compiled first.
Mix.ensure_application!(:inets)

ExUnit.start(exclude: exclude)
Exnode.Lab.Coverage.start()
