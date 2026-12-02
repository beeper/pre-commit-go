// Package lpfieldsurl logs in to a server the user picks, so its credential fields have no fixed domain.
package lpfieldsurl

import "maunium.net/go/mautrix/bridgev2"

var serverFields = []bridgev2.LoginInputDataField{
	{Type: bridgev2.LoginInputFieldTypeURL, ID: "server", Name: "Server"},
}

var credentialFields = []bridgev2.LoginInputDataField{
	{Type: bridgev2.LoginInputFieldTypeUsername, ID: "username", Name: "Username"},
	{Type: bridgev2.LoginInputFieldTypePassword, ID: "password", Name: "Password"},
}
