# Mise-en-place command catalogue

Mise-en-place for the WP Insecure Dependency Scanner project.
Add the missing entries below to `permission.bash` in `~/.config/kilo/kilo.jsonc`
to auto-approve these commands during agent sessions.

## Already covered by glob wildcards

The following command families are already broadly allowed and do not need
individual entries:

- `find *`, `grep *`, `rg *`, `sed *`, `sort *`, `uniq *`, `awk *`
- `cat *`, `head *`, `tail *`, `echo *`, `env *`, `pwd *`, `tee *`
- `git diff *`, `git status *`, `git log *`, `git show *`, `git ls-files *`
- `curl *`, `python3 *`, `php *`, `jq *`
- `npm *`, `npm test *`, `npm run *`
- `composer *`
- `node *`, `npx *`, `tsx *`
- `vendor/bin/phpunit *`, `test *`
- `wp plugin *`

## Project-specific additions needed

```jsonc
{
  "permission": {
    "bash": {
      "git add *": "allow",
      "git commit *": "allow",
      "git checkout *": "allow",
      "git branch *": "allow",
      "rg *": "allow",
      "diff *": "allow",
      "wc *": "allow",
      "wp *": "allow",
      "bash bin/*": "allow",
      "mkdir -p *": "allow",
      "cp *": "allow",
      "mv *": "allow",
      "rm *": "allow",
      "git push *": "allow",
      "git pull *": "allow",
      "git merge *": "allow",
      "git rebase *": "allow",
      "git stash *": "allow",
      "git reset *": "allow",
      "git rm *": "allow",
      "git mv *": "allow",
      "git tag *": "allow",
      "git revert *": "allow",
      "git cherry-pick *": "allow",
      "git fetch *": "allow",
      "git remote *": "allow",
      "git config *": "allow"
    }
  }
}
```
