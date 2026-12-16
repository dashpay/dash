// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_SHAREDMNREGTXDIALOG_H
#define BITCOIN_QT_SHAREDMNREGTXDIALOG_H

#include <consensus/amount.h>
#include <evo/providertx.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <QDialog>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QtGlobal>

#include <cstddef>
#include <map>
#include <optional>
#include <set>
#include <vector>

class QWidget;

class MasternodeOperationRunner;
class SharedMnStatusBoard;
class UniValue;
class WalletModel;

namespace interfaces {
class Node;
} // namespace interfaces

QT_BEGIN_NAMESPACE
class QLabel;
class QPushButton;
QT_END_NAMESPACE

//! A shared masternode registration that somebody prepared in the console
//! ("protx shared_register_prepare") and handed over as raw transaction hex.
//!
//! It shows the terms the transaction registers, marks the shares this wallet
//! holds, and walks the registration through the same steps the console does:
//! approving it with this wallet's share owner keys ("protx shared_sign"),
//! collecting everyone else's approvals ("protx shared_combine"), signing this
//! wallet's funding inputs, and broadcasting it once every input is signed.
//! Each step hands back text the console accepts, and accepts the text the
//! console hands out, so GUI and console participants can share one
//! registration.
class SharedMnRegistrationTxDialog : public QDialog
{
    Q_OBJECT

    friend class SharedMnWizardTests;

public:
    SharedMnRegistrationTxDialog(interfaces::Node& node, WalletModel* wallet_model, QWidget* parent = nullptr);
    ~SharedMnRegistrationTxDialog() override;

    //! Import pasted or opened text: the registration's transaction hex (the
    //! first one, or a copy that has come further), or the result of "protx
    //! shared_sign" for it. Returns false, with the reason shown, when nothing
    //! was taken from it.
    bool importText(const QString& text);

    //! Ignores Esc and window-close while the wallet is signing
    void reject() override;

private Q_SLOTS:
    void onPaste();
    void onAction();
    void copyApproval();
    void copyTransaction();

private:
    //! What the primary button does next
    enum class Step {
        Approve,      //!< this wallet holds a share owner key that has not approved yet
        WaitApproval, //!< somebody else's approval is still missing
        SignFunding,  //!< approvals are combined and this wallet has inputs to sign
        WaitFunding,  //!< somebody else's funding input is still unsigned
        Broadcast,    //!< fully signed
        Sent,         //!< broadcast from this window
    };

    //! What this wallet puts into and takes out of the funding transaction
    struct OwnFunding {
        CAmount spent{0};                 //!< value of the inputs this wallet can sign
        CAmount change{0};                //!< outputs paying this wallet, other than the collateral
        int inputs{0};                    //!< number of inputs this wallet can sign
        std::set<size_t> unsigned_inputs; //!< those of them not fully signed yet
    };

    bool adoptTransaction(const QString& tx_hex, QString& error);
    bool absorbApprovals(const UniValue& entries, QString& error);
    //! Put the collected approvals into the payload once every share has one
    void combineIfComplete();

    Step step() const;
    bool combined() const;
    //! The unspent coin `outpoint` names: from the UTXO set unless this wallet
    //! has seen it spent, or from this wallet while it is unconfirmed
    std::optional<CTxOut> unspentCoin(const COutPoint& outpoint) const;
    //! Whether the script of `tx` input `index` spends its coin, or nullopt
    //! when this node cannot see that coin
    std::optional<bool> scriptVerifies(const CMutableTransaction& tx, size_t index) const;
    //! Whether input `index` carries a complete signature, judged against its
    //! coin when this node can see it
    bool inputSigned(size_t index) const;
    int unsignedInputCount() const;
    std::vector<size_t> ownShares() const;
    bool ownSharesApproved() const;
    //! Payouts of share `index` that go outside this wallet although the
    //! share carries this wallet's owner key
    QStringList foreignPayouts(size_t index) const;
    QStringList foreignPayouts() const;
    OwnFunding ownFunding() const;
    //! Why this wallet must not sign its funding inputs into this
    //! registration, or empty when it may
    QString fundingRefusal() const;
    QString fundingRefusal(const OwnFunding& funding) const;

    void approve();
    bool signFunding(QString& error);
    void broadcast();

    QString termsHtml() const;
    void refresh();
    void showStatus(const QString& text);
    void showError(const QString& text);
    void setBusy(bool busy);

    interfaces::Node& m_node;
    WalletModel* const m_wallet_model;
    //! Null without a wallet, in which case nothing can be signed
    MasternodeOperationRunner* const m_runner;

    bool m_has_tx{false};
    CMutableTransaction m_tx;
    CProRegTx m_payload;
    uint256 m_consent_hash;
    //! Verified approvals by share index, from the payload and from pasted results
    std::map<size_t, std::vector<unsigned char>> m_approvals;
    QString m_sent_txid;
    bool m_busy{false};
    bool m_destroying{false};

    QLabel* m_terms{nullptr};
    SharedMnStatusBoard* m_board{nullptr};
    QLabel* m_status_label{nullptr};
    QLabel* m_error_label{nullptr};
    QPushButton* m_paste_button{nullptr};
    QPushButton* m_copy_approval_button{nullptr};
    QPushButton* m_copy_tx_button{nullptr};
    QPushButton* m_close_button{nullptr};
    QPushButton* m_action_button{nullptr};
};

#endif // BITCOIN_QT_SHAREDMNREGTXDIALOG_H
