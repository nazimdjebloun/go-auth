package permissioncatalog

// PreviousLibrarySnapshot models an older library with identical app declarations.
// This constructor is available only to package tests, never library users.
func PreviousLibrarySnapshot(current *Catalog, absentKey string) *Catalog {
	old := &Catalog{libraryVersion: "v0.5.0", byKey: make(map[string]Definition)}
	for _, p := range current.Entries() {
		if p.Key != absentKey {
			if err := old.add(p); err != nil {
				panic(err)
			}
		}
	}
	return old
}
