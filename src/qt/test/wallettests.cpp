// Copyright (c) 2015-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/wallettests.h>
#include <qt/test/masternodetestutil.h>
#include <qt/test/util.h>

#include <chainparams.h>
#include <common/system.h>
#include <interfaces/chain.h>
#include <interfaces/node.h>
#include <qt/bitcoinamountfield.h>
#include <qt/bitcoinunits.h>
#include <qt/clientmodel.h>
#include <qt/optionsmodel.h>
#include <qt/qvalidatedlineedit.h>
#include <qt/sendcoinsdialog.h>
#include <qt/sendcoinsentry.h>
#include <qt/transactionfilterproxy.h>
#include <qt/transactiontablemodel.h>
#include <qt/transactionview.h>
#include <qt/walletmodel.h>
#include <qt/walletview.h>
#include <key_io.h>
#include <node/context.h>
#include <node/interface_ui.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <util/error.h>
#include <validation.h>
#include <validationinterface.h>
#include <wallet/coincontrol.h>
#include <wallet/receive.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>
#include <qt/overviewpage.h>
#include <qt/receivecoinsdialog.h>
#include <qt/recentrequeststablemodel.h>
#include <qt/receiverequestdialog.h>

#include <chrono>
#include <functional>
#include <memory>
#include <optional>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QDialogButtonBox>
#include <QListView>
#include <QObject>
#include <QPushButton>
#include <QSignalSpy>
#include <QSortFilterProxyModel>
#include <QTableView>
#include <QTextEdit>
#include <QTimer>
#include <QVBoxLayout>

using wallet::AddWallet;
using wallet::CWallet;
using wallet::CreateMockableWalletDatabase;
using wallet::GetBalance;
using wallet::RemoveWallet;
using wallet::WALLET_FLAG_AVOID_REUSE;
using wallet::WALLET_FLAG_DESCRIPTORS;
using wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS;
using wallet::WalletContext;
using wallet::WalletDescriptor;
using wallet::WalletRescanReserver;

namespace
{
//! Press "Yes" or "Cancel" buttons in modal send confirmation dialog,
//! after running before_answer.
void ConfirmSend(QString* text = nullptr, QMessageBox::StandardButton confirm_type = QMessageBox::Yes, std::function<void()> before_answer = {})
{
    QTimer::singleShot(0, [text, confirm_type, before_answer]() {
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (widget->inherits("SendConfirmationDialog")) {
                SendConfirmationDialog* dialog = qobject_cast<SendConfirmationDialog*>(widget);
                if (text) *text = dialog->text();
                if (before_answer) before_answer();
                QAbstractButton* button = dialog->button(confirm_type);
                button->setEnabled(true);
                button->click();
            }
        }
    });
}

//! Send coins to address and return txid. before_confirm runs once the
//! transaction is prepared, before the send is confirmed.
uint256 SendCoins(CWallet& wallet, SendCoinsDialog& sendCoinsDialog, const CTxDestination& address, CAmount amount,
                  QMessageBox::StandardButton confirm_type = QMessageBox::Yes, std::function<void()> before_confirm = {})
{
    QVBoxLayout* entries = sendCoinsDialog.findChild<QVBoxLayout*>("entries");
    SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(address)));
    entry->findChild<BitcoinAmountField*>("payAmount")->setValue(amount);
    uint256 txid;
    boost::signals2::scoped_connection c(wallet.NotifyTransactionChanged.connect([&txid](const uint256& hash, ChangeType status) {
        if (status == CT_NEW) txid = hash;
    }));
    ConfirmSend(/*text=*/nullptr, confirm_type, std::move(before_confirm));
    bool invoked = QMetaObject::invokeMethod(&sendCoinsDialog, "sendButtonClicked", Q_ARG(bool, false));
    assert(invoked);
    return txid;
}

//! Find index of txid in transaction list.
QModelIndex FindTx(const QAbstractItemModel& model, const uint256& txid)
{
    QString hash = QString::fromStdString(txid.ToString());
    int rows = model.rowCount({});
    for (int row = 0; row < rows; ++row) {
        QModelIndex index = model.index(row, 0, {});
        if (model.data(index, TransactionTableModel::TxHashRole) == hash) {
            return index;
        }
    }
    return {};
}

void CompareBalance(WalletModel& walletModel, CAmount expected_balance, QLabel* balance_label_to_check, bool use_privacy_formatting)
{
    BitcoinUnit unit = walletModel.getOptionsModel()->getDisplayUnit();
    QString balanceComparison = use_privacy_formatting
        ? BitcoinUnits::floorHtmlWithPrivacy(unit, expected_balance, BitcoinUnits::SeparatorStyle::ALWAYS, false)
        : BitcoinUnits::formatWithUnit(unit, expected_balance, false/*, BitcoinUnits::SeparatorStyle::ALWAYS*/);
    QCOMPARE(balance_label_to_check->text().trimmed(), balanceComparison);
}

// Verify the 'useAvailableBalance' functionality. With and without manually selected coins.
// Case 1: No coin control selected coins.
// 'useAvailableBalance' should fill the amount edit box with the total available balance
// Case 2: With coin control selected coins.
// 'useAvailableBalance' should fill the amount edit box with the sum of the selected coins values.
void VerifyUseAvailableBalance(SendCoinsDialog& sendCoinsDialog, const WalletModel& walletModel)
{
    // Verify first entry amount and "useAvailableBalance" button
    QVBoxLayout* entries = sendCoinsDialog.findChild<QVBoxLayout*>("entries");
    QVERIFY(entries->count() == 1); // only one entry
    SendCoinsEntry* send_entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    QVERIFY(send_entry->getValue().amount == 0);
    // Now click "useAvailableBalance", check updated balance (the entire wallet balance should be set)
    Q_EMIT send_entry->useAvailableBalance(send_entry);
    QVERIFY(send_entry->getValue().amount == walletModel.getCachedBalance().balance);

    // Now manually select two coins and click on "useAvailableBalance". Then check updated balance
    // (only the sum of the selected coins should be set).
    int COINS_TO_SELECT = 2;
    auto coins = walletModel.wallet().listCoins();
    CAmount sum_selected_coins = 0;
    int selected = 0;
    QVERIFY(coins.size() == 1); // context check, coins received only on one destination
    for (const auto& [outpoint, tx_out] : coins.begin()->second) {
        sendCoinsDialog.getCoinControl()->Select(outpoint);
        sum_selected_coins += tx_out.txout.nValue;
        if (++selected == COINS_TO_SELECT) break;
    }
    QVERIFY(selected == COINS_TO_SELECT);

    // Now that we have 2 coins selected, "useAvailableBalance" should update the balance label only with
    // the sum of them.
    Q_EMIT send_entry->useAvailableBalance(send_entry);
    QVERIFY(send_entry->getValue().amount == sum_selected_coins);
}

void SyncUpWallet(const std::shared_ptr<CWallet>& wallet, interfaces::Node& node)
{
    WalletRescanReserver reserver(*wallet);
    reserver.reserve();
    CWallet::ScanResult result = wallet->ScanForWalletTransactions(Params().GetConsensus().hashGenesisBlock, /*start_height=*/0, /*max_height=*/{}, reserver, /*fUpdate=*/true, /*save_progress=*/false);
    QCOMPARE(result.status, CWallet::ScanResult::SUCCESS);
    QCOMPARE(result.last_scanned_block, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
    QVERIFY(result.last_failed_block.IsNull());
}

std::shared_ptr<CWallet> SetupLegacyWatchOnlyWallet(interfaces::Node& node, TestChain100Setup& test)
{
    std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(node.context()->chain.get(), "", CreateMockableWalletDatabase());
    AddWallet(*node.walletLoader().context(), wallet);
    wallet->LoadWallet();
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        wallet->SetupLegacyScriptPubKeyMan();
        // Add watched key
        CPubKey pubKey = test.coinbaseKey.GetPubKey();
        bool import_keys = wallet->ImportPubKeys({pubKey.GetID()}, {{pubKey.GetID(), pubKey}} , /*key_origins=*/{}, /*add_keypool=*/false, /*internal=*/false, /*timestamp=*/1);
        assert(import_keys);
        wallet->SetLastBlockProcessed(105, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
    }
    SyncUpWallet(wallet, node);
    return wallet;
}

std::shared_ptr<CWallet> SetupDescriptorsWallet(interfaces::Node& node, TestChain100Setup& test)
{
    std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(node.context()->chain.get(), "", CreateMockableWalletDatabase());
    AddWallet(*node.walletLoader().context(), wallet);
    wallet->LoadWallet();
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->SetupDescriptorScriptPubKeyMans("", "");

    // Add the coinbase key
    FlatSigningProvider provider;
    std::string error;
    std::unique_ptr<Descriptor> desc = Parse("combo(" + EncodeSecret(test.coinbaseKey) + ")", provider, error, /* require_checksum=*/ false);
    assert(desc);
    WalletDescriptor w_desc(std::move(desc), 0, 0, 1, 1);
    if (!wallet->AddWalletDescriptor(w_desc, provider, "", false)) assert(false);
    CTxDestination dest = PKHash(test.coinbaseKey.GetPubKey());
    wallet->SetAddressBook(dest, "", wallet::AddressPurpose::RECEIVE);
    wallet->SetLastBlockProcessed(105, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
    SyncUpWallet(wallet, node);
    wallet->SetBroadcastTransactions(true);
    return wallet;
}

struct MiniGUI {
public:
    SendCoinsDialog sendCoinsDialog;
    TransactionView transactionView;
    OptionsModel optionsModel;
    std::unique_ptr<ClientModel> clientModel;
    std::unique_ptr<WalletModel> walletModel;

    MiniGUI(interfaces::Node& node) : optionsModel(node) {
        bilingual_str error;
        QVERIFY(optionsModel.Init(error));
        clientModel = std::make_unique<ClientModel>(node, &optionsModel);
    }

    void initModelForWallet(interfaces::Node& node, const std::shared_ptr<CWallet>& wallet)
    {
        WalletContext& context = *node.walletLoader().context();
        walletModel = std::make_unique<WalletModel>(interfaces::MakeWallet(context, wallet), *clientModel);
        sendCoinsDialog.setModel(walletModel.get());
        transactionView.setModel(walletModel.get());
    }

};

//! Simple qt wallet tests.
//
// Test widgets can be debugged interactively calling show() on them and
// manually running the event loop, e.g.:
//
//     sendCoinsDialog.show();
//     QEventLoop().exec();
//
// This also requires overriding the default minimal Qt platform:
//
//     QT_QPA_PLATFORM=xcb     src/qt/test/test_dash-qt  # Linux
//     QT_QPA_PLATFORM=windows src/qt/test/test_dash-qt  # Windows
//     QT_QPA_PLATFORM=cocoa   src/qt/test/test_dash-qt  # macOS
void TestGUI(interfaces::Node& node, const std::shared_ptr<CWallet>& wallet, TestChain100Setup& test)
{
    WalletContext& context = *node.walletLoader().context();
    // Create widgets for sending coins and listing transactions.
    MiniGUI mini_gui(node);
    mini_gui.initModelForWallet(node, wallet);
    WalletModel& walletModel = *mini_gui.walletModel;
    SendCoinsDialog& sendCoinsDialog = mini_gui.sendCoinsDialog;
    ClientModel& clientModel = *mini_gui.clientModel;
    WalletView walletView(&walletModel, nullptr);
    walletView.setClientModel(&clientModel);
    QSignalSpy notified(&walletView, &WalletView::incomingTransaction);

    // Update walletModel cached balance which will trigger an update for the 'labelBalance' QLabel.
    walletModel.pollBalanceChanged();
    // Check balance in send dialog
    CompareBalance(walletModel, walletModel.wallet().getBalance(), sendCoinsDialog.findChild<QLabel*>("labelBalance"), false);

    // Check 'UseAvailableBalance' functionality
    VerifyUseAvailableBalance(sendCoinsDialog, walletModel);

    // Send two transactions, and verify they are added to transaction list.
    TransactionTableModel* transactionTableModel = walletModel.getTransactionTableModel();
    QCOMPARE(transactionTableModel->rowCount({}), 105);
    uint256 txid1 = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 5 * COIN);
    uint256 txid2 = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 10 * COIN);
    // Transaction table model updates on a QueuedConnection, so process events to ensure it's updated.
    qApp->processEvents();
    QCOMPARE(transactionTableModel->rowCount({}), 107);
    QCOMPARE(notified.count(), 2);
    QVERIFY(FindTx(*transactionTableModel, txid1).isValid());
    QVERIFY(FindTx(*transactionTableModel, txid2).isValid());

    // A send that cannot be broadcast is reported as an error instead of as
    // sent, and is abandoned so its coins are spendable again. The fee ceiling
    // is lowered after the transaction is prepared, so only the broadcast
    // refuses it.
    {
        QSignalSpy sent(&sendCoinsDialog, &SendCoinsDialog::coinsSent);
        QSignalSpy messages(&sendCoinsDialog, &SendCoinsDialog::message);
        const CAmount balance{walletModel.wallet().getBalance()};
        const CAmount max_fee{wallet->m_default_max_tx_fee};
        const uint256 refused{SendCoins(*wallet, sendCoinsDialog, PKHash(), 2 * COIN, QMessageBox::Yes,
                                        [&wallet] { wallet->m_default_max_tx_fee = 1; })};
        wallet->m_default_max_tx_fee = max_fee;
        QVERIFY(!refused.IsNull());
        QCOMPARE(sent.count(), 0);
        QCOMPARE(messages.count(), 1);
        QCOMPARE(messages.first().at(2).toUInt(), static_cast<unsigned int>(CClientUIInterface::MSG_ERROR));
        QVERIFY(!node.context()->mempool->exists(refused));
        QCOMPARE(walletModel.wallet().getBalance(), balance);
        // Its new row raises no "Sent transaction" notification.
        qApp->processEvents();
        QVERIFY(FindTx(*transactionTableModel, refused).isValid());
        QCOMPARE(notified.count(), 2);
        // The form is kept for a retry.
        QVBoxLayout* entries{sendCoinsDialog.findChild<QVBoxLayout*>("entries")};
        SendCoinsEntry* entry{qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget())};
        QCOMPARE(entry->findChild<BitcoinAmountField*>("payAmount")->value(), 2 * COIN);
    }

    // Retrying a refused send can rebuild the identical transaction, which the
    // wallet holds abandoned: it is committed and sent like a new one.
    {
        const QList<SendCoinsRecipient> recipients{
            SendCoinsRecipient{QString::fromStdString(EncodeDestination(PKHash())), "", 3 * COIN, ""}};
        WalletModelTransaction retried{recipients};
        QCOMPARE(walletModel.prepareTransaction(retried, wallet::CCoinControl{}).status, WalletModel::OK);
        const CAmount balance{walletModel.wallet().getBalance()};
        const CAmount max_fee{wallet->m_default_max_tx_fee};
        wallet->m_default_max_tx_fee = 1;
        const auto over_max_fee{walletModel.sendCoins(retried, /*fIsCoinJoin=*/false)};
        wallet->m_default_max_tx_fee = max_fee;
        QCOMPARE(over_max_fee.status, WalletModel::TransactionCommitFailed);
        QCOMPARE(over_max_fee.reasonCommitFailed,
                 QString::fromStdString(TransactionErrorString(TransactionError::MAX_FEE_EXCEEDED).original));
        QCOMPARE(walletModel.wallet().getBalance(), balance);
        QCOMPARE(walletModel.sendCoins(retried, /*fIsCoinJoin=*/false).status, WalletModel::OK);
        QVERIFY(node.context()->mempool->exists(retried.getWtx()->GetHash()));
        QVERIFY(walletModel.wallet().getBalance() < balance);

        // Mined through another path before the wallet processed the block
        // (this wallet does not follow the chain yet), it was sent.
        WalletModelTransaction mined{
            {SendCoinsRecipient{QString::fromStdString(EncodeDestination(PKHash())), "", 4 * COIN, ""}}};
        QCOMPARE(walletModel.prepareTransaction(mined, wallet::CCoinControl{}).status, WalletModel::OK);
        test.CreateAndProcessBlock({CMutableTransaction{*mined.getWtx()}}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));
        QCOMPARE(walletModel.sendCoins(mined, /*fIsCoinJoin=*/false).status, WalletModel::OK);

        // Committed again once mined, it stays confirmed and its inputs spent.
        // The wallet follows the chain for this, as a loaded wallet does.
        wallet->m_chain_notifications_handler = node.context()->chain->handleNotifications(wallet);
        test.CreateAndProcessBlock({CMutableTransaction{*retried.getWtx()}}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));
        node.context()->validation_signals->SyncWithValidationInterfaceQueue();
        const CAmount mined_balance{walletModel.wallet().getBalance()};
        QCOMPARE(walletModel.sendCoins(retried, /*fIsCoinJoin=*/false).status, WalletModel::OK);
        interfaces::WalletTxStatus status{};
        interfaces::WalletOrderForm order_form;
        bool in_mempool{false};
        int num_blocks{0};
        walletModel.wallet().getWalletTxDetails(retried.getWtx()->GetHash(), status, order_form, in_mempool, num_blocks);
        QCOMPARE(status.depth_in_main_chain, 1);
        QCOMPARE(walletModel.wallet().getBalance(), mined_balance);

        // Relayed through another path and seen by the wallet first, it still
        // gets what the send records about it, such as the payment message.
        WalletModelTransaction relayed{
            {SendCoinsRecipient{QString::fromStdString(EncodeDestination(PKHash())), "", 1 * COIN, "relayed elsewhere"}}};
        QCOMPARE(walletModel.prepareTransaction(relayed, wallet::CCoinControl{}).status, WalletModel::OK);
        bilingual_str relay_error;
        QCOMPARE(node.broadcastTransaction(relayed.getWtx(), /*max_tx_fee=*/0, relay_error), TransactionError::OK);
        node.context()->validation_signals->SyncWithValidationInterfaceQueue();
        QCOMPARE(walletModel.sendCoins(relayed, /*fIsCoinJoin=*/false).status, WalletModel::OK);
        walletModel.wallet().getWalletTxDetails(relayed.getWtx()->GetHash(), status, order_form, in_mempool, num_blocks);
        QVERIFY(in_mempool);
        QCOMPARE(order_form, (interfaces::WalletOrderForm{{"Message", "relayed elsewhere"}}));
    }

    // The mempool's reason reaches the caller: of two sends prepared over the
    // same coin, the second is refused as a conflict of the first.
    {
        std::optional<COutPoint> coin;
        for (const auto& [dest, coins] : walletModel.wallet().listCoins()) {
            for (const auto& [outpoint, out] : coins) {
                if (!coin && !out.is_spent && out.depth_in_main_chain > 0) coin = outpoint;
            }
        }
        QVERIFY(coin);
        wallet::CCoinControl same_coin;
        same_coin.Select(*coin);
        same_coin.m_allow_other_inputs = false;
        const QList<SendCoinsRecipient> recipients{
            SendCoinsRecipient{QString::fromStdString(EncodeDestination(PKHash())), "", COIN, ""}};
        WalletModelTransaction first{recipients};
        WalletModelTransaction conflict{recipients};
        QCOMPARE(walletModel.prepareTransaction(first, same_coin).status, WalletModel::OK);
        QCOMPARE(walletModel.prepareTransaction(conflict, same_coin).status, WalletModel::OK);
        QCOMPARE(walletModel.sendCoins(first, /*fIsCoinJoin=*/false).status, WalletModel::OK);
        const auto refused{walletModel.sendCoins(conflict, /*fIsCoinJoin=*/false)};
        QCOMPARE(refused.status, WalletModel::TransactionCommitFailed);
        QVERIFY2(refused.reasonCommitFailed.contains("txn-mempool-conflict"), qPrintable(refused.reasonCommitFailed));
    }

    // With avoid_reuse, a refused send's input address stays marked as used
    // after the abandon, as for any abandoned transaction. The balance leaves
    // out every coin at that address, so a send above what remains fails the
    // balance check, although the coins are spendable again.
    {
        // The wallet follows the chain by now. Let it process the earlier sends'
        // mempool notifications first, or they would mark their inputs as used.
        node.context()->validation_signals->SyncWithValidationInterfaceQueue();
        wallet->SetWalletFlag(WALLET_FLAG_AVOID_REUSE);
        std::optional<COutPoint> coin;
        for (const auto& [dest, coins] : walletModel.wallet().listCoins()) {
            for (const auto& [outpoint, out] : coins) {
                if (!coin && out.depth_in_main_chain > 0 &&
                    out.txout.scriptPubKey == GetScriptForRawPubKey(test.coinbaseKey.GetPubKey())) {
                    coin = outpoint;
                }
            }
        }
        QVERIFY(coin);
        wallet::CCoinControl one_coin;
        one_coin.Select(*coin);
        one_coin.m_allow_other_inputs = false;
        const QList<SendCoinsRecipient> recipients{
            SendCoinsRecipient{QString::fromStdString(EncodeDestination(PKHash())), "", COIN, ""}};
        WalletModelTransaction refused{recipients};
        QCOMPARE(walletModel.prepareTransaction(refused, one_coin).status, WalletModel::OK);
        const CAmount max_fee{wallet->m_default_max_tx_fee};
        wallet->m_default_max_tx_fee = 1;
        QCOMPARE(walletModel.sendCoins(refused, /*fIsCoinJoin=*/false).status, WalletModel::TransactionCommitFailed);
        wallet->m_default_max_tx_fee = max_fee;
        const CAmount unused{walletModel.wallet().getBalance()};
        const CAmount spendable{GetBalance(*wallet, /*min_depth=*/0, /*avoid_reuse=*/false).m_mine_trusted};
        QVERIFY(unused + COIN < spendable);
        qApp->processEvents();
        walletModel.pollBalanceChanged();
        QCOMPARE(walletModel.getCachedBalance().balance, unused);
        WalletModelTransaction over_unused{
            {SendCoinsRecipient{QString::fromStdString(EncodeDestination(PKHash())), "", unused + COIN, ""}}};
        QCOMPARE(walletModel.prepareTransaction(over_unused, wallet::CCoinControl{}).status, WalletModel::AmountExceedsBalance);
        // Coin control can still pick the refused send's coin.
        WalletModelTransaction retried{recipients};
        QCOMPARE(walletModel.prepareTransaction(retried, one_coin).status, WalletModel::OK);
        QCOMPARE(walletModel.sendCoins(retried, /*fIsCoinJoin=*/false).status, WalletModel::OK);
        QVERIFY(node.context()->mempool->exists(retried.getWtx()->GetHash()));
        // The model's balance only refreshes if the wallet lock is free, so
        // let the wallet finish processing the send's mempool notification.
        node.context()->validation_signals->SyncWithValidationInterfaceQueue();
        // Cached balances were computed under the flag.
        wallet->UnsetWalletFlag(WALLET_FLAG_AVOID_REUSE);
        wallet->MarkDirty();
        qApp->processEvents();
    }

    // A fee rate that changed with a block while the send dialog was hidden is
    // up to date once the dialog is shown.
    {
        QVERIFY(!sendCoinsDialog.isVisible());
        sendCoinsDialog.setClientModel(&clientModel);
        const QLabel* fee_label{sendCoinsDialog.findChild<QLabel*>("labelSmartFee")};
        const QString old_fee{fee_label->text()};
        const CFeeRate min_fee{wallet->m_min_fee};
        wallet->m_min_fee = CFeeRate{COIN / 1000};
        Q_EMIT clientModel.numBlocksChanged(clientModel.getNumBlocks(), QDateTime::currentDateTime(), QString{}, 1.0,
                                            SyncType::BLOCK_SYNC, SynchronizationState::POST_INIT);
        QCOMPARE(fee_label->text(), old_fee);
        sendCoinsDialog.show();
        const BitcoinUnit unit{walletModel.getOptionsModel()->getDisplayUnit()};
        QCOMPARE(fee_label->text(), BitcoinUnits::formatWithUnit(unit, COIN / 1000) + "/kB");
        sendCoinsDialog.hide();
        wallet->m_min_fee = min_fee;
    }

    // Check current balance on OverviewPage
    OverviewPage overviewPage;
    overviewPage.setClientModel(&clientModel);
    overviewPage.setWalletModel(&walletModel);
    walletModel.pollBalanceChanged(); // Manual balance polling update
    CompareBalance(walletModel, walletModel.wallet().getBalance(), overviewPage.findChild<QLabel*>("labelBalance"), true);

    // Check that each autobackup failure state selects its specific tooltip on the CoinJoin status label
    {
        QLabel* coinJoinLabel = overviewPage.findChild<QLabel*>("labelCoinJoinEnabled");
        QVERIFY(coinJoinLabel != nullptr);
        const int nWalletBackupsOld = nWalletBackups;

        nWalletBackups = 0;
        overviewPage.coinJoinStatus(/*fForce=*/true);
        QCOMPARE(coinJoinLabel->toolTip(), QString("Automatic backups are disabled, no mixing available!"));

        nWalletBackups = -1;
        overviewPage.coinJoinStatus(/*fForce=*/true);
        QCOMPARE(coinJoinLabel->toolTip(),
                 QString("ERROR! Failed to create automatic backup, see debug.log for details.<br><br>Mixing is "
                         "disabled, please close your wallet and fix the issue!"));

        nWalletBackups = -2;
        overviewPage.coinJoinStatus(/*fForce=*/true);
        QCOMPARE(coinJoinLabel->toolTip(),
                 QString("WARNING! Failed to replenish keypool, please unlock your wallet to do so."));

        nWalletBackups = nWalletBackupsOld;
    }

    // Check Request Payment button
    ReceiveCoinsDialog receiveCoinsDialog;
    receiveCoinsDialog.setModel(&walletModel);
    RecentRequestsTableModel* requestTableModel = walletModel.getRecentRequestsTableModel();

    // Label input
    QLineEdit* labelInput = receiveCoinsDialog.findChild<QLineEdit*>("reqLabel");
    labelInput->setText("TEST_LABEL_1");

    // Amount input
    BitcoinAmountField* amountInput = receiveCoinsDialog.findChild<BitcoinAmountField*>("reqAmount");
    amountInput->setValue(1);

    // Message input
    QLineEdit* messageInput = receiveCoinsDialog.findChild<QLineEdit*>("reqMessage");
    messageInput->setText("TEST_MESSAGE_1");
    int initialRowCount = requestTableModel->rowCount({});
    QPushButton* requestPaymentButton = receiveCoinsDialog.findChild<QPushButton*>("receiveButton");
    requestPaymentButton->click();
    QString address;
    BitcoinUnit unit = walletModel.getOptionsModel()->getDisplayUnit();
    for (QWidget* widget : QApplication::topLevelWidgets()) {
        if (widget->inherits("ReceiveRequestDialog")) {
            ReceiveRequestDialog* receiveRequestDialog = qobject_cast<ReceiveRequestDialog*>(widget);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("payment_header")->text(), QString("Payment information"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("uri_tag")->text(), QString("URI:"));
            QString uri = receiveRequestDialog->QObject::findChild<QLabel*>("uri_content")->text();
            QCOMPARE(uri.count("dash:"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("address_tag")->text(), QString("Address:"));
            QVERIFY(address.isEmpty());
            address = receiveRequestDialog->QObject::findChild<QLabel*>("address_content")->text();
            QVERIFY(!address.isEmpty());

            QCOMPARE(uri.count("amount=0.00000001"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("amount_tag")->text(), QString("Amount:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("amount_content")->text(), QString::fromStdString("0.00000001 ") + BitcoinUnits::name(unit));

            QCOMPARE(uri.count("label=TEST_LABEL_1"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("label_tag")->text(), QString("Label:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("label_content")->text(), QString("TEST_LABEL_1"));

            QCOMPARE(uri.count("message=TEST_MESSAGE_1"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("message_tag")->text(), QString("Message:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("message_content")->text(), QString("TEST_MESSAGE_1"));
        }
    }

    // Clear button
    QPushButton* clearButton = receiveCoinsDialog.findChild<QPushButton*>("clearButton");
    clearButton->click();
    QCOMPARE(labelInput->text(), QString(""));
    QCOMPARE(amountInput->value(), CAmount(0));
    QCOMPARE(messageInput->text(), QString(""));

    // Check addition to history
    int currentRowCount = requestTableModel->rowCount({});
    QCOMPARE(currentRowCount, initialRowCount+1);

    // Check addition to wallet
    std::vector<std::string> requests = walletModel.wallet().getAddressReceiveRequests();
    QCOMPARE(requests.size(), size_t{1});
    RecentRequestEntry entry;
    DataStream{MakeUCharSpan(requests[0])} >> entry;
    QCOMPARE(entry.nVersion, int{1});
    QCOMPARE(entry.id, int64_t{1});
    QVERIFY(entry.date.isValid());
    QCOMPARE(entry.recipient.address, address);
    QCOMPARE(entry.recipient.label, QString{"TEST_LABEL_1"});
    QCOMPARE(entry.recipient.amount, CAmount{1});
    QCOMPARE(entry.recipient.message, QString{"TEST_MESSAGE_1"});
    QCOMPARE(entry.recipient.sPaymentRequest, std::string{});
    QCOMPARE(entry.recipient.authenticatedMerchant, QString{});

    // Check Remove button
    QTableView* table = receiveCoinsDialog.findChild<QTableView*>("recentRequestsView");
    table->selectRow(currentRowCount-1);
    QPushButton* removeRequestButton = receiveCoinsDialog.findChild<QPushButton*>("removeRequestButton");
    removeRequestButton->click();
    QCOMPARE(requestTableModel->rowCount({}), currentRowCount-1);

    // Verify Date sort order across confirmed, conflicted, and pending rows sharing a timestamp in both directions.
    {
        const uint256 block10{WITH_LOCK(cs_main, return test.m_node.chainman->ActiveChain()[10]->GetBlockHash())};
        const CTxDestination dest{PKHash(test.coinbaseKey.GetPubKey())};
        auto add_same_time = [&](uint8_t tag, const wallet::TxState& state) {
            CMutableTransaction tx;
            tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{tag}), 0});
            tx.vout.emplace_back(COIN, GetScriptForDestination(dest));
            LOCK(wallet->cs_wallet);
            wallet::CWalletTx* wtx{wallet->AddToWallet(MakeTransactionRef(std::move(tx)), state, nullptr, false)};
            assert(wtx != nullptr);
            wtx->nTimeSmart = wtx->nTimeReceived = 1700000100;
            return wtx->GetHash();
        };
        const Txid conf_id{add_same_time(1, wallet::TxStateConfirmed{block10, 10, 1})};
        const Txid conflict_id{add_same_time(2, wallet::TxStateBlockConflicted{block10, 10})};
        const Txid pending_id{add_same_time(3, wallet::TxStateInMempool{})};
        transactionTableModel->refreshWallet(/*force=*/true);

        for (const Qt::SortOrder order : {Qt::DescendingOrder, Qt::AscendingOrder}) {
            QSortFilterProxyModel ref;
            ref.setSortRole(Qt::EditRole);
            ref.setSourceModel(transactionTableModel);
            ref.sort(TransactionTableModel::Date, order);

            TransactionFilterProxy proxy;
            proxy.setTypeFilter(TransactionFilterProxy::ALL_TYPES);
            proxy.setShowInactive(true);
            proxy.setSortRole(Qt::EditRole);
            proxy.setSourceModel(transactionTableModel);
            proxy.sort(TransactionTableModel::Date, order);

            QCOMPARE(proxy.rowCount(), ref.rowCount());
            for (int r = 0; r < ref.rowCount(); ++r) {
                QCOMPARE(proxy.mapToSource(proxy.index(r, 0)).row(), ref.mapToSource(ref.index(r, 0)).row());
            }
            const int conf_row{FindTx(proxy, conf_id).row()};
            const int conflict_row{FindTx(proxy, conflict_id).row()};
            const int pending_row{FindTx(proxy, pending_id).row()};
            QVERIFY(conf_row >= 0 && conflict_row >= 0 && pending_row >= 0);
            if (order == Qt::DescendingOrder) {
                QVERIFY(pending_row < conf_row && pending_row < conflict_row);
            } else {
                QVERIFY(conf_row < pending_row && conflict_row < pending_row);
            }
        }
    }

    // The button is disabled when the dialog is shown after the wallet ran out of addresses
    QVERIFY(!receiveCoinsDialog.isVisible());
    {
        LOCK(wallet->cs_wallet);
        wallet->DeactivateScriptPubKeyMan(Assert(wallet->GetScriptPubKeyMan(/*internal=*/false))->GetID(), /*internal=*/false);
    }
    Q_EMIT walletModel.canGetAddressesChanged();
    QVERIFY(requestPaymentButton->isEnabled());
    receiveCoinsDialog.show();
    QVERIFY(!requestPaymentButton->isEnabled());
    receiveCoinsDialog.hide();

    RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);

    // Check removal from wallet
    QCOMPARE(walletModel.wallet().getAddressReceiveRequests().size(), size_t{0});
}

void TestGUIWatchOnly(interfaces::Node& node, TestChain100Setup& test)
{
    const std::shared_ptr<CWallet>& wallet = SetupLegacyWatchOnlyWallet(node, test);

    // Create widgets and init models
    MiniGUI mini_gui(node);
    mini_gui.initModelForWallet(node, wallet);
    WalletModel& walletModel = *mini_gui.walletModel;
    SendCoinsDialog& sendCoinsDialog = mini_gui.sendCoinsDialog;

    // Update walletModel cached balance which will trigger an update for the 'labelBalance' QLabel.
    walletModel.pollBalanceChanged();
    // Check balance in send dialog
    CompareBalance(walletModel, walletModel.wallet().getBalances().watch_only_balance,
                   sendCoinsDialog.findChild<QLabel*>("labelBalance"), false);

    // Set change address
    sendCoinsDialog.getCoinControl()->destChange = GetDestinationForKey(test.coinbaseKey.GetPubKey(), OutputType::LEGACY);

    // Time to reject "save" PSBT dialog ('SendCoins' locks the main thread until the dialog receives the event).
    QTimer timer;
    timer.setInterval(500);
    QObject::connect(&timer, &QTimer::timeout, [&](){
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (widget->inherits("QMessageBox") && widget->objectName().compare("psbt_copied_message") == 0) {
                QMessageBox* dialog = qobject_cast<QMessageBox*>(widget);
                QAbstractButton* button = dialog->button(QMessageBox::Discard);
                button->setEnabled(true);
                button->click();
                timer.stop();
                break;
            }
        }
    });
    timer.start(500);

    // Send tx and verify PSBT copied to the clipboard.
    SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 5 * COIN, QMessageBox::Save);
    const std::string& psbt_string = QApplication::clipboard()->text().toStdString();
    QVERIFY(!psbt_string.empty());

    // Decode psbt
    std::optional<std::vector<unsigned char>> decoded_psbt = DecodeBase64(psbt_string);
    QVERIFY(decoded_psbt);
    PartiallySignedTransaction psbt;
    std::string err;
    QVERIFY(DecodeRawPSBT(psbt, MakeByteSpan(*decoded_psbt), err));
    RemoveWallet(*node.walletLoader().context(), wallet, /*load_on_start=*/std::nullopt);
}

void TestGUI(interfaces::Node& node)
{
    // Set up wallet and chain with 105 blocks (5 mature blocks for spending).
    TestChain100Setup test;
    for (int i = 0; i < 5; ++i) {
        test.CreateAndProcessBlock({}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));
    }
    node.setContext(&test.m_node);

    // Legacy watch-only wallet test
    // Verify PSBT creation.
    // Dash: runs first, TestGUI() below mines blocks past height 105
    TestGUIWatchOnly(node, test);

    // "Full" GUI tests, use descriptor wallet
    const std::shared_ptr<CWallet>& desc_wallet = SetupDescriptorsWallet(node, test);
    TestGUI(node, desc_wallet, test);
}

} // namespace

void WalletTests::walletTests()
{
    TestGUI(m_node);
}

//! An unlock handed from one owner to another relocks the wallet once, when
//! its last owner goes away.
void WalletTests::unlockContextMove()
{
    TestChain100Setup test;
    m_node.setContext(&test.m_node);
    WalletContext& context{*m_node.walletLoader().context()};
    const auto wallet{MasternodeTestUtil::MakeCoinbaseWallet(m_node, context, test, "unlock", /*encrypt=*/true)};
    QVERIFY(wallet != nullptr);
    MasternodeTestUtil::WalletGuard guard{context, wallet};
    MasternodeTestUtil::GuiModels models{m_node};
    QVERIFY(models.ok);
    WalletModel wallet_model(interfaces::MakeWallet(context, wallet), models.client);
    connect(&wallet_model, &WalletModel::requireUnlock, [&wallet_model] {
        wallet_model.setWalletLocked(/*locked=*/false, "test passphrase");
    });
    QCOMPARE(wallet_model.getEncryptionStatus(), WalletModel::Locked);

    // emplace moves the returned context; the moved-from one must not relock.
    std::optional<WalletModel::UnlockContext> held;
    held.emplace(wallet_model.requestUnlock());
    QVERIFY(held->isValid());
    QCOMPARE(wallet_model.getEncryptionStatus(), WalletModel::Unlocked);
    held.reset();
    QCOMPARE(wallet_model.getEncryptionStatus(), WalletModel::Locked);
}
