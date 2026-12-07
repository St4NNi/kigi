-- Definition hash of each tool call's tool when the call was shown for
-- approval (JSON object: tool call ID to hash). Approval runs only that
-- definition.
ALTER TABLE messages ADD COLUMN tool_call_pins TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(tool_call_pins));
