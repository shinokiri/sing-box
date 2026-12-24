package option

// AppScope is installed only in the in-memory rule set of a protected Android
// session. Package names and Android UIDs are positive evidence, never exemptions.
type AppScope struct {
	Packages map[string]bool
	UIDs     map[int32]bool
	// Named is set only when projecting an existing per-app deny. Limit the
	// deny to its named apps when identified, retain it for uncertain owners.
	Named map[string]bool
}

// AppGuard comes exclusively from local choices. A profile cannot populate it.
type AppGuard struct {
	Scope   *AppScope
	Group   string
	Allowed []string
	Ready   bool
}

func (i *AppScope) Protects(uid int32, packages []string) bool {
	if uid < 0 || len(packages) == 0 || i.Named == nil && i.UIDs[uid] {
		return true
	}
	// Android system resolvers and isolated processes may represent another app.
	appID := uid % 100000
	switch appID {
	case 0, 1000, 1051, 1073:
		return true
	}
	// An SDK sandbox uses its host app UID plus 10000 on the same Android user.
	if appID >= 20000 && appID <= 29999 && i.UIDs[uid-10000] {
		return true
	}
	if appID >= 90000 {
		return true
	}
	identified := false
	for _, pkg := range packages {
		switch pkg {
		case "", "android", "com.android.networkstack", "com.android.resolv", "com.google.android.networkstack":
			return true
		}
		if i.Packages[pkg] {
			if i.Named == nil || i.Named[pkg] {
				return true
			}
			identified = true
		}
	}
	return !identified && i.UIDs[uid]
}
