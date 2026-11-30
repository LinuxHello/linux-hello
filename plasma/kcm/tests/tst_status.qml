// The status section's words (#454). Run with tests/run.sh.
import QtQuick
import QtTest
import "../ui/status.js" as Status

TestCase {
    name: "Status"

    function test_each_known_code_has_words_of_its_own() {
        var codes = ["tpm-cleared", "policy-pin-only", "context-unsatisfiable:login", "pin-lock-damaged",
                     "pin-locked:600", "tpm-dictionary-limit-low", "pin-expires-soon:5", "pin-expired"];
        codes.forEach(function (code) {
            var rows = Status.rows(JSON.stringify([[code, "warning", "Run linuxhello-ctl doctor."]]));
            compare(rows.length, 1, code);
            verify(rows[0].text.indexOf("no words for") < 0, code + " has words of its own");
            verify(rows[0].text.indexOf("linuxhello-ctl") < 0, code + " does not send the person to a command");
        });
        compare(Status.rows('[["pin-expires-soon:5","warning",""]]')[0].text, "Your PIN expires in 5 days. Change it below.");
        compare(Status.rows('[["context-unsatisfiable:sudo","severe",""]]')[0].text.indexOf("sudo") > 0, true);
    }

    function test_an_unknown_code_is_shown_as_a_generic_warning() {
        var rows = Status.rows('[["something-new","warning","…"]]');
        compare(rows.length, 1);
        compare(rows[0].severity, "warning");
        verify(rows[0].text.indexOf("something-new") > 0);
    }

    function test_no_condition_shows_nothing() {
        compare(Status.rows("[]").length, 0);
        compare(Status.rows("null").length, 0);
        compare(Status.rows("not json").length, 0);
    }

    function test_severe_conditions_come_first() {
        var rows = Status.rows('[["pin-expired","warning",""],["tpm-cleared","severe",""]]');
        compare(rows[0].severity, "severe");
    }
}
