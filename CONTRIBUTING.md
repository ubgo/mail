# Contributing

- Changes land through a pull request, squash-merged; release tags go on the squashed commit after `task ci` is green on it.
- Run `task check` before pushing, and `task hooks:install` once per clone (the names guard).
- Every pull request says why it exists: the problem, who hits it, what it makes possible. Use synthetic names only (acme, example.com, alice).
- Behaviour is an option with a documented default; nothing weakens a default silently.
