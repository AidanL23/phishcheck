package rules

// All returns every offline rule in the order they run; DNS() holds the rest.
// Report order is decided at assembly (severity, then rule ID), so order here
// is only for reading. A new rule does nothing until it's listed here.
func All() []Rule {
	// A fresh slice per call, so no caller can change another's rule list.
	return []Rule{
		replyToMismatch{},
		displayNameEmbeddedAddress{},
		displayNameBrandMismatch{},
		displayNameObfuscated{},
		senderNoTLD{},
		senderUnreadable{},
		freeMailboxOrganization{},
		senderDefaultTenant{},
		senderDomainUnrelated{},
		returnPathMismatch{},
		noRecipient{},
		// Header rules (§3.6): Authentication-Results.
		authDMARCFail,
		authSPFFail,
		authDKIMFail,
		authSenderUnverified{},
		authResultsUntrusted{},
		authResultsMissing{},
		// Link rules (§4.2): where a click really goes.
		linkTextMismatch{},
		urlIPHost{},
		urlCredentialsInURL{},
		urlPunycode{},
		urlLookalikeDomain{},
		urlBrandInUnrelatedDomain{},
		urlShortener{},
		// Wording rules: what the mail says.
		pressureWording{},
		moneyOffer{},
		cryptoLure{},
		// Attachment rules (§4.3): what a file would do if opened.
		attachmentRiskyType{},
		attachmentDoubleExtension{},
		attachmentContentMismatch{},
		// Parser problems, so the analyst knows what the rules above couldn't see.
		parseError{},
		attachedEmailSkipped{},
	}
}
