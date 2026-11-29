// Linux Hello's page in System Settings (settings proposal A, #322). For now it says only whether
// the Agent answers; the sections follow (#454, #455, #456). It reaches the Agent only through the
// Agent Link and starts no program.
//
// C4 component: `kcm` (workspace.dsl, container plasma)
import QtQuick
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCM
import io.github.LinuxHello.AgentLink

KCM.SimpleKCM {
    id: page

    AgentLink {
        id: link
        Component.onCompleted: ping()
    }

    Kirigami.FormLayout {
        QQC2.Label {
            objectName: "agent-state"
            Kirigami.FormData.label: "Linux Hello:"
            text: link.reachable ? "Running" : "Not running. Sign-in with the face, a finger or the PIN is off; the account password still works."
            wrapMode: Text.WordWrap
        }
    }
}
