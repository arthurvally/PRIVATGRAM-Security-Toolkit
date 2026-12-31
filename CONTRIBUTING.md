# Contributing

Contributions should improve the portability, correctness or usability of the
fixture suite. Small reproducible examples are preferred.

**First-time contributors:** [report an independent reproduction](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/4), including failures or setup blockers. You do not need to submit code to help. The Android and iOS device-validation tasks are [#2](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/2) and [#3](https://github.com/arthurvally/PRIVATGRAM-Security-Toolkit/issues/3).

1. Discuss larger changes in an issue.
2. Use synthetic data and explain the independent source of expected outputs.
3. Add a positive or negative regression test when changing behavior.
4. Run `python tools/generate_fixtures.py --check`, both fixture comparisons
   and `python -m unittest discover -s tests -v`. If changing a native adapter,
   also run the corresponding `PST_TEST_NATIVE` regression tests.
5. Open a pull request describing changes, test results and limitations.

Do not submit anything copied from private systems, working keys, account data,
customer information, production identifiers or proprietary protocols. Only
contribute content you have the rights to distribute. Contributions are governed by the MIT license in [LICENSE](LICENSE).
