// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <interfaces/init.h>
#include <interfaces/node.h>
#include <qt/bitcoin.h>
#include <qt/guiconstants.h>
#include <qt/test/apptests.h>
#include <qt/test/optiontests.h>
#include <qt/test/proposalvotetests.h>
#include <qt/test/rpcnestedtests.h>
#include <qt/test/uritests.h>
#include <qt/test/trafficgraphdatatests.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#ifdef ENABLE_WALLET
#include <qt/test/addressbooktests.h>
#include <qt/test/coincontroltreewidgettests.h>
#include <qt/test/masternodemaintenancetests.h>
#include <qt/test/masternodewidgettests.h>
#include <qt/test/mnsharesessiontests.h>
#include <qt/test/sharedmnwidgettests.h>
#include <qt/test/sharedmnwizardtests.h>
#include <qt/test/providertransactiontests.h>
#include <qt/test/sharedmnwalkthroughtests.h>
#include <qt/test/wallettests.h>
#endif // ENABLE_WALLET

#include <QApplication>
#include <QDebug>
#include <QObject>
#include <QSettings>
#include <QTemporaryDir>
#include <QTest>

#include <functional>

#if defined(QT_STATIC)
#include <QtPlugin>
#if defined(QT_QPA_PLATFORM_MINIMAL)
Q_IMPORT_PLUGIN(QMinimalIntegrationPlugin);
#endif
#if defined(QT_QPA_PLATFORM_XCB)
Q_IMPORT_PLUGIN(QXcbIntegrationPlugin);
#elif defined(QT_QPA_PLATFORM_WINDOWS)
Q_IMPORT_PLUGIN(QWindowsIntegrationPlugin);
#elif defined(QT_QPA_PLATFORM_COCOA)
Q_IMPORT_PLUGIN(QCocoaIntegrationPlugin);
#elif defined(QT_QPA_PLATFORM_ANDROID)
Q_IMPORT_PLUGIN(QAndroidPlatformIntegrationPlugin)
#endif
#endif

const std::function<void(const std::string&)> G_TEST_LOG_FUN{};

const std::function<std::vector<const char*>()> G_TEST_COMMAND_LINE_ARGUMENTS{};

const std::function<std::string()> G_TEST_GET_FULL_NAME{};

// This is all you need to run all the tests
int main(int argc, char* argv[])
{
    // Initialize persistent globals with the testing setup state for sanity.
    // E.g. -datadir in gArgs is set to a temp directory dummy value (instead
    // of defaulting to the default datadir), or globalChainParams is set to
    // regtest params.
    //
    // All tests must use their own testing setup (if needed).
    fs::create_directories([] {
        BasicTestingSetup dummy{ChainType::REGTEST};
        return gArgs.GetDataDirNet() / "blocks";
    }());

    std::unique_ptr<interfaces::Init> init = interfaces::MakeGuiInit(argc, argv);
    gArgs.ForceSetArg("-listen", "0");
    gArgs.ForceSetArg("-listenonion", "0");
    gArgs.ForceSetArg("-discover", "0");
    gArgs.ForceSetArg("-dnsseed", "0");
    gArgs.ForceSetArg("-fixedseeds", "0");
    gArgs.ForceSetArg("-natpmp", "0");

    std::string error;
    if (!gArgs.ReadConfigFiles(error, true)) QWARN(error.c_str());

    // Prefer the "minimal" platform for the test instead of the normal default
    // platform ("xcb", "windows", or "cocoa") so tests can't unintentionally
    // interfere with any background GUIs and don't require extra resources.
#if defined(WIN32)
    if (getenv("QT_QPA_PLATFORM") == nullptr) _putenv_s("QT_QPA_PLATFORM", "minimal");
#else
    setenv("QT_QPA_PLATFORM", "minimal", 0 /* overwrite */);
#endif

#ifdef Q_OS_MACOS
    // QMacStyle assumes a Cocoa platform window, which the minimal platform
    // does not provide. In particular, painting a QGroupBox can make Qt call
    // addSubview: on an invalid native object (QTBUG-49686).
    setenv("QT_STYLE_OVERRIDE", "fusion", 0 /* overwrite */);
#endif


    // Keep the GUI settings out of the user's config, where concurrent test runs would overwrite each other's.
    QTemporaryDir settings_dir;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings_dir.path());

    QCoreApplication::setOrganizationName(QAPP_ORG_NAME);
    QCoreApplication::setApplicationName(QAPP_APP_NAME_DEFAULT "-test");

    int num_test_failures{0};

    {
        BitcoinApplication app;
        app.createNode(*init);

        AppTests app_tests(app);
        num_test_failures += QTest::qExec(&app_tests);

        OptionTests options_tests(app.node());
        num_test_failures += QTest::qExec(&options_tests);

        ProposalVoteTests proposal_vote_tests;
        num_test_failures += QTest::qExec(&proposal_vote_tests);

        URITests test1;
        num_test_failures += QTest::qExec(&test1);

        RPCNestedTests test3(app.node());
        num_test_failures += QTest::qExec(&test3);

#ifdef ENABLE_WALLET
        MasternodeWidgetTests masternode_widget_tests(app.node());
        num_test_failures += QTest::qExec(&masternode_widget_tests);

        WalletTests test5(app.node());
        num_test_failures += QTest::qExec(&test5);

        AddressBookTests test6(app.node());
        num_test_failures += QTest::qExec(&test6);

        CoinControlTreeWidgetTests coin_control_tree_widget_tests;
        num_test_failures += QTest::qExec(&coin_control_tree_widget_tests);

        MnShareSessionTests mn_share_session_tests;
        num_test_failures += QTest::qExec(&mn_share_session_tests);

        SharedMnWidgetTests shared_mn_widget_tests;
        num_test_failures += QTest::qExec(&shared_mn_widget_tests);

        SharedMnWizardTests shared_mn_wizard_tests(app.node());
        num_test_failures += QTest::qExec(&shared_mn_wizard_tests);

        ProviderTransactionTests provider_transaction_tests(app.node());
        num_test_failures += QTest::qExec(&provider_transaction_tests);

        MasternodeMaintenanceTests masternode_maintenance_tests(app.node());
        num_test_failures += QTest::qExec(&masternode_maintenance_tests);

        SharedMnWalkthroughTests shared_mn_walkthrough_tests(app.node());
        num_test_failures += QTest::qExec(&shared_mn_walkthrough_tests);
#endif
        TrafficGraphDataTests test7;
        num_test_failures += QTest::qExec(&test7);

        if (num_test_failures) {
            qWarning("\nFailed tests: %d\n", num_test_failures);
        } else {
            qDebug("\nAll tests passed.\n");
        }
    }

    QSettings settings;
    settings.clear();

    return num_test_failures;
}
