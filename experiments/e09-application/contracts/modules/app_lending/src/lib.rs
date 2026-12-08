//! E09-LENDING covers deposit, collateral, borrowing, interest, repayment and withdrawal. Initial LTV is 50% with a
//! 75% liquidation threshold. Liquidators earn 10% of repayment in collateral, rounded up. Debt grows by 1% per
//! epoch rounded up, accruing to the lender. Only the actual admin sender may update prices. Check overborrowing,
//! insufficient collateral, rejection of healthy liquidations, failure after writes, partial liquidation and full
//! exit. This two-asset application ledger uses lender/admin 42 and borrower 43, with no live oracle or
//! multi-market routing.
#![no_std]
#![no_main]

mod app_lending {
    include!("../../../business.rs");
    use txplane_runtime::{
        entry_adapter::{self, object_input},
        tx_context,
    };

    // Wallet: [collateral asset, loan asset]. Market: [available cash, lender claim, total debt, collateral price].
    // Position: [collateral, debt, last accrual epoch]. Operations: 1 deposit, 2 pledge, 3 borrow, 4 repay, 5
    // withdraw collateral, 6 withdraw deposit, 7 admin repricing, 8 liquidate, 9 accrue. For liquidation the low
    // fourteen bits encode minimum collateral received.
    #[txplane_runtime::entry(module = app_lending)]
    pub fn run(value: u32) -> u32 {
        let (op, amount, minimum) = request(value);
        let wallet = object_input(0);
        let market = object_input(1);
        let position = object_input(2);
        let [mut collateral_cash, mut loan_cash] = words(wallet);
        let [mut cash, mut claim, mut total_debt, mut price] = words(market);
        let [mut collateral, mut debt, last] = words(position);
        let epoch = tx_context::epoch();
        if epoch < last || total_debt != debt || price == 0 {
            fail(1010, b"invalid lending accounting");
        }
        let sender = tx_context::sender();
        let permitted = match op {
            1 | 6 | 7 | 8 => sender == account(42),
            2..=5 => sender == account(43),
            9 => true,
            _ => fail(1018, b"unknown lending operation"),
        };
        if !permitted {
            fail(1011, b"lending role required");
        }
        let interest = mul(debt, epoch - last).div_ceil(100);
        debt = add(debt, interest);
        total_debt = add(total_debt, interest);
        claim = add(claim, interest);
        if interest > 0 {
            event(9, interest, epoch);
        }
        if op != 9 && amount == 0 {
            fail(1012, b"zero lending amount");
        }
        let mut seized = 0;
        match op {
            1 => {
                if loan_cash < amount {
                    fail(1012, b"supply funding");
                }
                loan_cash -= amount;
                cash = add(cash, amount);
                claim = add(claim, amount);
            }
            2 => {
                if collateral_cash < amount {
                    fail(1012, b"collateral funding");
                }
                collateral_cash -= amount;
                collateral = add(collateral, amount);
            }
            3 => {
                let next = add(debt, amount);
                if cash < amount || mul(next, 100) > mul(mul(collateral, price), 50) {
                    fail(1013, b"borrow collateral or liquidity");
                }
                cash -= amount;
                loan_cash = add(loan_cash, amount);
                debt = next;
                total_debt = add(total_debt, amount);
            }
            4 => {
                if amount > debt || amount > loan_cash {
                    fail(1014, b"repayment funding or debt");
                }
                loan_cash -= amount;
                cash = add(cash, amount);
                debt -= amount;
                total_debt -= amount;
            }
            5 => {
                if amount > collateral || mul(debt, 100) > mul(mul(collateral - amount, price), 50)
                {
                    fail(1013, b"withdrawal collateral ratio");
                }
                collateral -= amount;
                collateral_cash = add(collateral_cash, amount);
            }
            6 => {
                if amount > claim || amount > cash {
                    fail(1015, b"supply withdrawal liquidity");
                }
                claim -= amount;
                cash -= amount;
                loan_cash = add(loan_cash, amount);
            }
            7 => price = amount,
            8 => {
                if mul(debt, 100) <= mul(mul(collateral, price), 75)
                    || amount > debt
                    || amount > loan_cash
                {
                    fail(1016, b"position not liquidatable or funding");
                }
                seized = mul(amount, 110).div_ceil(mul(price, 100));
                if seized > collateral {
                    fail(1016, b"insufficient liquidation collateral");
                }
                loan_cash -= amount;
                cash = add(cash, amount);
                debt -= amount;
                total_debt -= amount;
                collateral -= seized;
                collateral_cash = add(collateral_cash, seized);
            }
            9 if amount == 0 && minimum == 0 => {}
            _ => fail(1018, b"invalid lending request"),
        }
        if op != 9 {
            event(op.into(), amount, if op == 8 { seized } else { debt });
        }
        store(wallet, &[collateral_cash, loan_cash]);
        store(market, &[cash, claim, total_debt, price]);
        store(position, &[collateral, debt, epoch]);
        if op == 8 && seized < minimum {
            fail(1017, b"liquidation minimum collateral");
        }
        op
    }

    txplane_runtime::txplane_domain_entry!(module = "app_lending", entries {
        0 => run { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
