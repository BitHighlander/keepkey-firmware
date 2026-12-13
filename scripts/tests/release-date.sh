bash -ec "date() { return 7; }; $(grep 'built_at=' .github/workflows/ci.yml)"
test "$?" = 7
