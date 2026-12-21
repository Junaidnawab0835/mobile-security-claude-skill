# Evals

Cases for the plugin eval runner. Each folder holds a `prompt.md` (a plain-words request a user might type) and `graders/` that check the right skill fired and the answer followed the rules.

Run from the plugin root:

```
claude plugin eval . --no-publish
```

Iterate on one case:

```
claude plugin eval . --case keys-leaked --runs 1 --ablation none --no-publish
```

Every run is a real model call on your account. `results/` is ignored by git.
