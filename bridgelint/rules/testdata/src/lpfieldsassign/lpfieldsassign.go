// Package lpfieldsassign sets AutofillDomain after building its fields.
package lpfieldsassign

import "maunium.net/go/mautrix/bridgev2"

func credentialField(t bridgev2.LoginInputFieldType, id string) bridgev2.LoginInputDataField {
	return bridgev2.LoginInputDataField{Type: t, ID: id}
}

func fields() []bridgev2.LoginInputDataField {
	out := []bridgev2.LoginInputDataField{
		{Type: bridgev2.LoginInputFieldTypeUsername, ID: "username", Name: "Username"},
		credentialField(bridgev2.LoginInputFieldTypePassword, "password"),
	}
	for i := range out {
		out[i].AutofillDomain = "example.com"
	}
	return out
}
