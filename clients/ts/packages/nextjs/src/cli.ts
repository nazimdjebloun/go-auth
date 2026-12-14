#!/usr/bin/env node
// `go-auth generate`. Every @go-auth package ships the same bin, so an app
// that installs only @go-auth/nextjs has it, and whichever copy a package manager
// links gives the same output: the generated config imports from the most
// specific @go-auth package in the app's package.json (this one otherwise).
import { main } from "@go-auth/client/cli";

main({ importFrom: "@go-auth/nextjs" });
