// Loaded by tests/plugin-loads.sh with the Agent Link's module on QML_IMPORT_PATH only, the way
// KDE's lock screen and other programs that are not Linux Hello's find a QML module (#436).
import QtQuick
import QtTest
import io.github.LinuxHello.AgentLink

TestCase {
    name: "AgentLinkPlugin"

    AgentLink { id: link }
    Greetd { id: greetd }

    function test_a_program_that_only_knows_qts_import_path_can_create_the_agent_link() {
        verify(link !== null)
        compare(typeof link.reachable, "boolean")
        compare(typeof link.stateJson, "string")
    }

    function test_a_program_that_only_knows_qts_import_path_can_create_the_greetd_link() {
        verify(greetd !== null)
        compare(typeof greetd.phase, "string")
    }
}
