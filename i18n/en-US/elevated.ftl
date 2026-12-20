# Text of the elevated helper and its protocol. Ids start with "elevated-".

elevated-error-oversized = The request to the administrator helper was too large ({ $size } bytes; the limit is { $limit }).
elevated-error-invalid = The administrator helper received a request it does not understand.
elevated-error-bad-schema-version = The administrator helper speaks another protocol version ({ $found }).
elevated-error-refused = The administrator helper refused: { $reason ->
        [unknown-operation] the operation is not one it performs
        [oversized] the request was too large
        [bad-schema-version] the protocol version differs
        [wrong-client] the request did not come from Candor
        [file-key-mismatch] the file is not the one in the confirmed plan
        [protected] the target is in a protected area
        [excluded] the target is on your exclusion list
        [command-not-in-catalogue] the command is not one Candor may run
       *[other] the request was not allowed
    }.
elevated-usage = Usage: candor-elevated --pipe <name>. Candor starts this helper itself, through the administrator prompt, for one confirmed operation; it does nothing on its own.
elevated-pipe-wrong-peer = The private connection to the administrator helper was refused: it came from process { $found }, not the expected process { $expected }.
elevated-pipe-oversized = A message on the private connection to the administrator helper was too large ({ $size } bytes; the limit is { $limit }), so it was not read.
elevated-pipe-bad-name = The administrator helper was given a connection name that is not Candor's.
elevated-error-refused-drifted = The administrator helper changed nothing: the setting is no longer what the confirmed plan expected.
elevated-error-refused-out-of-range = The administrator helper refused a name, path or count outside its limits.
