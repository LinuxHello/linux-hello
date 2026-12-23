// What the page says about the websites whose passkeys are lost (#157). Run with tests/run.sh.
import QtQuick
import QtTest
import "../ui/reset.js" as Reset

TestCase {
    name: "Reset"
    readonly property string two: '["bank.example","example.org"]'
    readonly property string clearedTpm: '[["tpm-cleared","severe","…"]]'

    function test_the_reset_names_the_websites_it_takes_the_passkeys_of() {
        var before = Reset.before(two);
        verify(before.indexOf("\n• bank.example\n• example.org\n") > 0);
        var after = Reset.after("reset", two);
        verify(after.indexOf("\n• bank.example\n• example.org\n") > 0);
        verify(after.indexOf("make a new one") > 0);
    }

    function test_nothing_is_called_lost_before_the_reset_is_done() {
        for (var r of ["", "resetting", "cancelled: ", "failure: not-recognised", "Unavailable"])
            compare(Reset.after(r, two), "");
    }

    function test_the_list_says_that_others_may_be_missing() {
        for (var list of [two, "[]"]) {
            verify(Reset.before(list).indexOf("There may be others") > 0);
            verify(Reset.after("reset", list).indexOf("There may be others") > 0);
        }
    }

    function test_a_list_that_cannot_be_read_is_never_shown_as_empty() {
        for (var list of ["null", "", "{}", "not json"]) {
            verify(Reset.before(list).indexOf("cannot say") > 0, list);
            verify(Reset.before(list).indexOf("no website") < 0, list);
        }
    }

    function test_a_cleared_tpm_names_the_websites_that_are_lost() {
        verify(Reset.cleared(clearedTpm, two).indexOf("\n• bank.example\n") > 0);
        for (var status of ["null", "[]", '[["pin-locked:60","warning","…"]]'])
            compare(Reset.cleared(status, two), "");
    }
}
