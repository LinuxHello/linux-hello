// The table of where each method works (#456). Run with tests/run.sh.
import QtQuick
import QtTest
import "../ui/methods.js" as Methods

TestCase {
    name: "Methods"
    readonly property string policy: JSON.stringify({
        toml: 'context.login.methods = ["pin", "fingerprint", "face"]\ncontext.sudo.methods = ["pin"]\ncontext.unlock.methods = ["pin", "face"]\npin.min_length = 6\n',
        managed: ["context.sudo.methods"]
    })

    function test_a_managed_cell_shows_a_padlock_and_cannot_be_changed() {
        var sudo = Methods.table(policy).filter(function (r) { return r.context === "sudo"; })[0];
        compare(sudo.managed, true);
        compare(sudo.methods.pin, true);
        compare(sudo.methods.face, false);
        compare(Methods.toggled("", policy, "sudo", "face", true), "", "nothing is written for a managed cell");
    }

    function test_a_change_writes_only_the_users_layer() {
        var mine = "# my own\n[context.login]\nfactors = 1\n";
        var out = Methods.toggled(mine, policy, "unlock", "face", false);
        compare(out, '# my own\n[context.login]\nfactors = 1\n\n[context.unlock]\nmethods = ["pin"]\n');
        var again = Methods.toggled(out, policy, "login", "face", false);
        verify(again.indexOf('[context.login]\nmethods = ["pin", "fingerprint"]\nfactors = 1') >= 0, again);
        verify(again.indexOf("# my own") === 0, "the rest of the layer is kept");
    }

    function test_an_invalid_policy_answer_is_shown_and_nothing_is_written() {
        compare(Methods.table("null").length, 0);
        compare(Methods.table("not json").length, 0);
        compare(Methods.toggled("", "null", "login", "pin", false), "");
    }

    function test_the_table_lists_the_contexts_the_policy_names() {
        var t = Methods.table(policy);
        compare(t.map(function (r) { return r.context; }).join(","), "login,unlock,sudo");
        compare(t[0].methods.fingerprint, true);
    }

    function test_each_save_ending_has_its_own_words() {
        compare(Methods.saveResultText(""), "");
        compare(Methods.saveResultText("saving"), "Saving…");
        compare(Methods.saveResultText("saved"), "Saved.");
        verify(Methods.saveResultText("cancelled: ").indexOf("Nothing was changed") >= 0);
        verify(Methods.saveResultText("Unavailable").indexOf("did not answer") >= 0);
        verify(Methods.saveResultText("NoAnswer").indexOf("did not answer") >= 0);
        verify(Methods.saveResultText("InvalidPolicy").indexOf("not allowed by the policy") >= 0);
        verify(Methods.saveResultText("InvalidArgument").indexOf("Set a PIN first") === 0);
        verify(Methods.saveResultText("failure: ").indexOf("would leave") >= 0);
        compare(Methods.saveResultText("odd"), "The change was not saved (odd).");
    }

    function test_a_wrong_or_locked_pin_is_named_as_the_pin() {
        compare(Methods.saveResultText("failure: not-recognised"), "The PIN is not right. Nothing was changed.");
        verify(Methods.saveResultText("locked-out: ").indexOf("locked after too many wrong tries") >= 0);
    }
}
