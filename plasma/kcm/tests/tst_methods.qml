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
}
