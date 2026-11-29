// SPDX-License-Identifier: LGPL-3.0-or-later
// Linux Hello's page in KDE's System Settings: the plugin that System Settings loads. It only
// registers the page, whose QML is compiled into this plugin (qrc:/kcm/kcm_linuxhello/main.qml).
// Everything the page does is QML calling the Agent through the Agent Link; no logic belongs here
// (ADR-0028, amendment of 2026-11-29; spike 0450).
//
// C4 component: `kcm` (workspace.dsl, container plasma)
#include <KPluginFactory>
#include <KQuickConfigModule>

class LinuxHelloKcm : public KQuickConfigModule
{
    Q_OBJECT
public:
    LinuxHelloKcm(QObject *parent, const KPluginMetaData &data)
        : KQuickConfigModule(parent, data)
    {
        // The page saves nothing itself: every change is an Agent call that applies at once.
        setButtons(NoAdditionalButton);
    }
};

K_PLUGIN_CLASS_WITH_JSON(LinuxHelloKcm, "kcm_linuxhello.json")

#include "kcm_linuxhello.moc"
