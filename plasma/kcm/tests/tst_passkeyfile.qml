// The passkey file section's checks and words (#704). Run with tests/run.sh.
import QtQuick
import QtTest
import "../ui/passkeyfile.js" as PasskeyFile

TestCase {
    name: "PasskeyFile"
    readonly property string none: '{"exists":false}'
    readonly property string there: '{"exists":true}'

    function test_a_new_file_needs_the_password_twice_and_an_existing_one_once() {
        compare(PasskeyFile.problem("a password", "", none), "The two passwords are not the same.");
        compare(PasskeyFile.problem("a password", "a password", none), "");
        compare(PasskeyFile.problem("a password", "", there), "");
        // Not known whether there is one: ask twice.
        compare(PasskeyFile.exists("null"), null);
        compare(PasskeyFile.problem("a password", "", "null"), "The two passwords are not the same.");
    }

    function test_a_password_over_128_bytes_is_refused_before_the_agent_is_asked() {
        var longest = "a".repeat(128);
        compare(PasskeyFile.problem(longest, longest, none), "");
        verify(PasskeyFile.problem(longest + "a", longest + "a", none).indexOf("too long") > 0);
        compare(PasskeyFile.bytes("a\u00e9\u20ac\ud83d\udd11"), 1 + 2 + 3 + 4);
        verify(PasskeyFile.problem("\u00e9".repeat(65), "", there).indexOf("too long") > 0);
    }

    function test_a_wrong_pin_and_a_wrong_password_have_words_of_their_own() {
        compare(PasskeyFile.resultText("failure: not-recognised"), "The PIN is not right. Nothing was changed.");
        verify(PasskeyFile.resultText("failure: ").indexOf("Your PIN was right") > 0);
        verify(PasskeyFile.resultText("locked-out: ").indexOf("locked") > 0);
        compare(PasskeyFile.resultText("failure: timeout"), "Linux Hello did not answer. Nothing was changed.");
        compare(PasskeyFile.resultText("ready"), "Done. Linux Hello can open the file with your PIN.");
        compare(PasskeyFile.resultText(""), "");
    }

    function test_the_introduction_says_when_the_file_is_used() {
        [none, there].forEach(function (file) {
            verify(PasskeyFile.introduction(file).indexOf("websites that your policy sends to KeePassXC") > 0);
        });
        verify(PasskeyFile.introduction(there).indexOf("You have such a file") > 0);
    }
}
