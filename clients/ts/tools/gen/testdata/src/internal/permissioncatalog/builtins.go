package permissioncatalog

var builtins = []definition{
	app("goauth.app.users.read", "Read users"),
	org("goauth.org.roles.update", "Update roles"),
}
