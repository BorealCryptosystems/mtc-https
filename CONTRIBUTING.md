# Contributing

Follow the [Linux/amd64 build instructions](INSTALL.md#development-build)
with Go 1.27.5 and the pinned Bigfoot CA workspace. Keep changes focused,
run gofmt on edited Go files and include successful and negative tests.
Run the [additional checks](INSTALL.md#additional-checks), including the
race detector and four bounded fuzz targets. Document any missing evidence.

In a pull request, describe the behavior, compatibility implications,
versions, commands and results. Update the interface contract and threat
model for changes to trust boundaries, limits or public behavior. Preserve
notices and document provenance for imported code. Keep credentials,
local qualification artifacts and private reports out of the repository.
Use the [private security channel](SECURITY.md) for suspected vulnerabilities.
