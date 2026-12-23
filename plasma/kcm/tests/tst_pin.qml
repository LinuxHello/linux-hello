// The PIN section's checks and words (#455). Run with tests/run.sh.
import QtQuick
import QtTest
import "../ui/pin.js" as Pin

TestCase {
    name: "Pin"
    readonly property string rules: '{"min":6,"max":127,"required":["digits"],"disallowed":[]}'

    function test_without_a_pin_the_first_run_steps_show() {
        compare(Pin.isSet('{"set":false,"changedAt":0}'), false);
        compare(Pin.isSet('{"set":true,"changedAt":1700000000}'), true);
        compare(Pin.isSet("null"), null);
    }

    function test_the_rules_show_before_typing() {
        compare(Pin.rulesSentence(rules), "A PIN has 6 to 127 characters, with at least a digit.");
        compare(Pin.rulesSentence("null"), "");
    }

    function test_two_different_new_pins_are_refused_before_the_agent_is_asked() {
        compare(Pin.problem("246810", "246811", rules), "The two new PINs are not the same.");
        compare(Pin.problem("2468", "2468", rules), "The new PIN is too short: it needs at least 6 characters.");
        compare(Pin.problem("abcdefg", "abcdefg", rules), "The new PIN needs a digit.");
        compare(Pin.problem("246810", "246810", rules), "");
    }

    function test_an_emoji_in_a_pin_is_one_character() {
        var key = "\ud83d\udd11";
        compare(Pin.problem("1234" + key, "1234" + key, rules), "The new PIN is too short: it needs at least 6 characters.");
        compare(Pin.problem("12345" + key, "12345" + key, rules), "");
    }

    function test_a_refusal_shows_its_reason() {
        compare(Pin.resultText("failure: not-recognised"), "The current PIN is not right. Nothing was changed.");
        compare(Pin.resultText("Unavailable"), "Linux Hello did not answer. Nothing was changed.");
        compare(Pin.resultText("success"), "Done. Your PIN is saved.");
        compare(Pin.resultText(""), "");
    }
}
