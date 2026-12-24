- **The Authenticator tab's "New credential" dialog closes when its key is
  unplugged or another key is selected.** Only the typed secret was cleared:
  the dialog stayed open over the next key, so a credential meant for one key
  could be added to another. ([#329])
