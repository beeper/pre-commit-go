module example.com/poolmod

go 1.22

require (
	example.com/sharedlib v0.0.0
	maunium.net/go/mautrix v0.0.0
)

replace (
	example.com/sharedlib => ../src/example.com/sharedlib
	maunium.net/go/mautrix => ../src/maunium.net/go/mautrix
)
