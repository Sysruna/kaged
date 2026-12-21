# Contributing to `kaged`

1. Never enable `shell=True`.
2. Add regression tests for every new bypass or dangerous flag pattern.
3. Sign off every commit with `git commit -s` (DCO 1.1).

```bash
python3 -m py_compile kaged/*.py tests/*.py
python3 -m unittest discover -s tests -v
```
