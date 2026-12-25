# ordin-solve

Dependency resolution, the preference policy and conflict explanations. Layer 2 (engine), licensed GPL-3.0-or-later.

`solve(candidates, request)` returns a lock (`ordin-plan`'s `Lock`): every package installed, with its facets, and every requirement that had alternatives, with the one taken and the policy rule that took it.

The solver is [resolvo](https://github.com/mamba-org/resolvo), a CDCL SAT solver, behind this interface so another can replace it. How the dependency language maps onto it:

| Ordin | resolvo |
| --- | --- |
| An atom | A union of version sets: the package of that name, and every package providing the atom. A versioned requirement is met only by a versioned provide. |
| `nginx[doc]` | The version set of a facet proxy, a name with one solvable per version that has the facet |
| `a and b` | Two requirements |
| `a or b` | One union, sorted by the preference policy; an alternative that is more than one atom is a branch, a name with one solvable that carries its requirements |
| `not a`, conflicts | Constraints on every name that could meet `a`, except the package's own: a package never conflicts with itself |
| `a if b` | A conditional requirement, each atom of `b` through a condition proxy that is installed exactly when something meets it; `a or not b` when `b` has a `not`, `a` needs a constraint, or the condition would expand to more than 64 groups |

The preference policy, in order: the policy's `prefer` for the atom, installed, named in the level, the repository's priority, needed by the solution anyway, written first in the `or` group, then by name. Within a package, the installed version comes first, then the newest.

The solver stops after the request's budget, and a panic inside resolvo is caught and returned as an error. Recommends and supplements are a second pass over the hard solution, which never changes what it chose (ORD-213).

resolvo's answer isn't taken on trust. Version 0.12.2 can drop a conditional requirement and return a solution that breaks it ([resolvo#316](https://github.com/mamba-org/resolvo/issues/316)), so every lock is checked against the request, the wishes and each package's requirements and conflicts as written, without the solver's model. One that breaks a rule is solved again with every `a if b` written as `a or not b`, which doesn't use resolvo's conditions, and checked again. If that breaks a rule too, the result is an error, never the lock.

`check(candidates, request, lock)` runs the same check on a lock solved somewhere else, as the `verify` helper does on the `solve` helper's (ORD-430): its machine, request and policy must be the request's, and its packages must break no rule. Wishes only add packages, whose own rules are checked like any other's, so they aren't asked for.

The tests include the real dependencies of 24 Debian server packages, in `tests/data/trixie-server.jsonl`, written by `cargo xtask solve-sample --update`.
