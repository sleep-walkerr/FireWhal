// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2025-2026 Paxton Walker

// import UI screens
mod ui;
use ui::app::{App, AppScreen, HashState};
use crossterm::{
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen, SetTitle},
};

use ratatui::{prelude::*, widgets::*, Terminal};
use std::{
    error::Error, f32::consts::E, io::{self,stdout}, ops::{self, RangeBounds, RangeTo}, sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    }, time::{Duration, Instant}
};

use tokio::{
    task::spawn_blocking,
    time::sleep,
    sync::{broadcast, mpsc},
};
use firewhal_core::{ipc_client_connection, DEFAULT_IPC_ENDPOINT, FireWhalMessage, StatusUpdate, StatusPing};
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::Mutex;

use crate::ui::app;


// Upon entering the interface selection menu, have the TUI send a message requesting the interface list
// The userspace loader receives the message, scans for interfaces, and then sends a request response
// The TUI then populates the list with the message it receives containing the available interfaces


#[tokio::main]
async fn main() -> Result<(), io::Error> {
    // Connect to IPC
    // `to_zmq_tx` is for the TUI to send messages TO the ZMQ task.
    // `from_zmq_rx` is for the TUI to receive messages FROM the ZMQ task.
    let (to_zmq_tx, to_zmq_rx) = mpsc::channel::<FireWhalMessage>(32);
    let (from_zmq_tx, mut from_zmq_rx) = mpsc::channel::<FireWhalMessage>(32);
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(1);


    // Spawn the ZMQ task.
    // `to_zmq_rx` is the `outgoing_rx` for the ZMQ task.
    // `from_zmq_tx` is the `incoming_tx` for the ZMQ task.
    let ipc_connection = tokio::spawn(ipc_client_connection(DEFAULT_IPC_ENDPOINT.to_string(), to_zmq_rx, from_zmq_tx, shutdown_rx, "TUI".to_string(), None));

    // Setup terminal
    enable_raw_mode()?;
    let mut stdout = stdout();
    execute!(stdout, EnterAlternateScreen, crossterm::cursor::Hide, SetTitle("FireWhal 🔥🐳"))?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?; // ⬅ clear screen before drawing

    // Main app variable needs multiple ownership, accomplished by Arc and Mutex
    // Arc allows for multiple owners for a piece of data, and mutex is used to lock usage to one owner at a time
    let app= Arc::new(Mutex::new(App::default())); 
    // Add sender channel to app to allow interfaces to send IPC messages
    app.lock().await.to_zmq_tx = Some(to_zmq_tx.clone());

    let tick_rate = Duration::from_millis(100);
    let mut last_tick = Instant::now();

    // Incoming Message Processing
    //--Clone reference to use in subroutine
    let app_clone  = Arc::clone(&app);

    // Craft Ident message
    let ident_message = FireWhalMessage::Status(StatusUpdate {
        component: "TUI".to_string(),
        is_healthy: true,
        message: "Ready".to_string(),
    }
    );
    
    // Send Ident Message
    match to_zmq_tx.send(ident_message).await {
        Ok(_) => {
            let mut app_guard = app_clone.lock().await;
            app_guard.debug_print.add_message("[TUI]: StatusUpdate Message Sent".to_string());
        },
        Err(e) => {
            let mut app_guard = app_clone.lock().await;
            app_guard.debug_print.add_message(format!("[TUI]: Failed to send StatusMessage with error {}", e));
        }
    }

    // Craft component ping 
    let ping_message = FireWhalMessage::Ping(StatusPing {
        source: "TUI".to_string(),
    });

    // Send component ping
    match to_zmq_tx.send(ping_message).await {
        Ok(_) => {
            let mut app_guard = app_clone.lock().await;
            app_guard.debug_print.add_message("[TUI]: StatusPing Message Sent".to_string());
        },
        Err(e) => {
            let mut app_guard = app_clone.lock().await;
            app_guard.debug_print.add_message(format!("[TUI]: Failed to send StatusPing with error {}", e));
        }
    }
    
    tokio::spawn(async move {
        while let Some(message) = from_zmq_rx.recv().await {
            let mut app_guard = app_clone.lock().await;
            match message {
                FireWhalMessage::Debug(msg) => {
                    let formatted_msg = format!("[{}]: {}", msg.source, msg.content);
                    app_guard.debug_print.add_message(formatted_msg);
                }
                FireWhalMessage::InterfaceResponse(response) => {
                    if response.source == "Daemon" {
                        // Clear vector entries
                        app_guard.available_interfaces.clear_interfaces();
                        // Add new entries
                        for interface in response.current_interfaces.iter() {app_guard.available_interfaces.add_interface(interface.to_string());}
                        for interface in response.interface_state.enforced_interfaces.iter() {app_guard.toggled_interfaces.insert(interface.to_string());}
                    }
                }
                FireWhalMessage::Pong(pong) => {   
                    app_guard.debug_print.add_message(format!("[{}]: Pong Received", pong.source));
                    match pong.source.as_str() {
                        "Daemon" => {
                            app_guard.main_menu.set_daemon_status(true)
                        }
                        "Firewall" => {
                            app_guard.main_menu.set_firewall_status(true)
                        }
                        "DiscordBot" => {
                            app_guard.main_menu.set_discord_bot_status(true)
                        }
                        "IPC" => {
                            app_guard.main_menu.set_ipc_status(true)
                        }
                        _ => {}
                    
                    }
                }
                // C1 (design doc §2.4): the daemon reports its config health
                // here — never is_healthy=true while any config file is
                // missing/malformed. The main menu shows the degraded state
                // (yellow banner + "Degraded" row) instead of green.
                FireWhalMessage::Status(status) => {
                    if status.component == "Daemon" {
                        app_guard.main_menu.set_daemon_status(true);
                        app_guard
                            .main_menu
                            .set_degraded(if status.is_healthy {
                                None
                            } else {
                                Some(status.message.clone())
                            });
                        app_guard
                            .debug_print
                            .add_message(format!("[Daemon]: Status: {}", status.message));
                    }
                }
                FireWhalMessage::PermissiveModeTuple(tuple_message) =>
                {
                    if tuple_message.component == "Firewall" {
                        for lineage_tuple in tuple_message.lineage_tuple.clone() {
                            app_guard.debug_print.add_message(format!("[TUI]: Permissive Mode Tuple Received: [{}]", lineage_tuple.0));
                        }
                        app_guard.process_lineage_tuple_list.add_tuple(tuple_message.lineage_tuple.iter().cloned().collect());
                        // Select the first item if nothing is selected
                        if app_guard.permissive_mode_list_state.lineage_list_state.selected().is_none() {
                            app_guard.permissive_mode_list_state.lineage_list_state.select(Some(0));
                        }
                    }
                    
                }
                FireWhalMessage::RulesResponse(rules_message) => {
                    app_guard.debug_print.add_message(format!("[TUI]: RulesResponse Received."));
                    // Clear existing rules and add new ones
                    app_guard.rules.clear();
                    app_guard.incoming_rules.clear();
                    // For now, we only show outgoing rules. This can be expanded later.
                    app_guard.rules.extend(rules_message.outgoing_rules);
                    app_guard.incoming_rules.extend(rules_message.incoming_rules);
                    app_guard.default_incoming = rules_message.default_incoming;
                    app_guard.default_outgoing = rules_message.default_outgoing;

                    // Select the first item if nothing is selected
                    if app_guard.outgoing_rule_state.table_state.selected().is_none() {
                        app_guard.outgoing_rule_state.table_state.select(Some(0));
                    }
                    if app_guard.incoming_rule_state.table_state.selected().is_none() {
                        app_guard.incoming_rule_state.table_state.select(Some(0));
                    }
                }
                FireWhalMessage::AppsResponse(app_id_message) => {
                    app_guard.debug_print.add_message(format!("[TUI]: AppIdsResponse Received."));

                    // Clear existing apps and add new ones
                    app_guard.apps.clear();
                    // Also clear the hash states
                    app_guard.hash_states.clear();

                    app_guard.apps.extend(app_id_message.apps.into_iter());

                    let apps_to_hash: std::collections::HashMap<String, firewhal_core::AppIdentity> = app_guard.apps.clone();
                    if !apps_to_hash.is_empty() {
                        // Set all hashes to unchecked initially
                        for name in apps_to_hash.keys() {
                            app_guard.hash_states.insert(name.clone(), HashState::Unchecked);
                        }

                        // Send each hash request individually
                        for (app_name, app_identity) in apps_to_hash {
                            let hashes_request_msg = FireWhalMessage::HashRequest(firewhal_core::TUIHashRequest {
                                component: "TUI".to_string(),
                                app_to_get_hash_for: (app_name, app_identity),
                            });

                            if let Some(zmq_sender) = &app_guard.to_zmq_tx {
                                if let Err(e) = zmq_sender.try_send(hashes_request_msg) {
                                    _ = &app_guard.debug_print.add_message(format!("Failed to send HashRequest message: {}", e));
                                }
                            } else { _ = &app_guard.debug_print.add_message("found no zmq sender".to_string()); }
                        }
                    }

                    // Select the first item if nothing is selected
                    if app_guard.app_list_state.table_state.selected().is_none() {
                        app_guard.app_list_state.table_state.select(Some(0));
                    }
                }
                FireWhalMessage::HashResponse(message) => { //*** */
                    let (app_name, daemon_identity) = message.app_with_updated_hash;
                    app_guard.debug_print.add_message(format!("[TUI]: HashResponse received for '{}'.", app_name));

                    if let Some(local_identity) = app_guard.apps.get(&app_name) {
                        let new_state = if local_identity.hash == daemon_identity.hash {
                            HashState::Valid
                        } else {
                            HashState::Invalid
                        };
                        app_guard.hash_states.insert(app_name, new_state);
                    }
                }
                FireWhalMessage::HashUpdateResponse(message) => { //*** */
                    let (app_name, updated_identity) = message.updated_app;
                    app_guard.debug_print.add_message(format!("[TUI]: HashUpdateResponse received for '{}'.", app_name));

                    // Update the local app data with the new, correct hash from the daemon.
                    app_guard.apps.insert(app_name.clone(), updated_identity);
                    // Since the hash is now up-to-date, we can mark it as Valid.
                    app_guard.hash_states.insert(app_name, HashState::Valid);
                }
                // #182: kernel's point-in-time in-kernel state dump.
                FireWhalMessage::StateResponse(snapshot) => {
                    app_guard.debug_print.add_message(format!(
                        "[TUI]: StateResponse received ({} connections, {} rules).",
                        snapshot.connections.len(),
                        snapshot.outgoing_rules.len() + snapshot.incoming_rules.len()
                    ));
                    app_guard.state_view.apply_snapshot(snapshot);
                }
                // #182: daemon's C1 config-health view.
                FireWhalMessage::ConfigHealthResponse(view) => {
                    app_guard.state_view.apply_health(view);
                }
                _ => {}
            }
        }
    });

    loop {
        let mut app_guard = app.lock().await;

        terminal.draw(|f| ui::render(f, &mut app_guard))?;

        let timeout = tick_rate
            .checked_sub(last_tick.elapsed()).unwrap_or(Duration::from_secs(0));

        if event::poll(timeout)? {
            if let Event::Key(key) = event::read()? {
                match key.code {
                    KeyCode::Char('q') if app_guard.focus_on_navigation =>  break, // Only quit from navigation
                    KeyCode::Tab => {
                        app_guard.next_screen(); // This just toggles focus now.
                    },
                    KeyCode::Up if app_guard.focus_on_navigation => {
                        let old_screen = app_guard.screen;
                        app_guard.select_prev_nav_item(); // This changes app_guard.screen
                        let new_screen = app_guard.screen;

                        // Handle state changes when leaving a screen
                        handle_screen_exit(old_screen, new_screen, &mut app_guard);
                        // Handle state changes when entering a screen
                        handle_screen_enter(&mut app_guard);
                    },
                    KeyCode::Down if app_guard.focus_on_navigation => {
                        let old_screen = app_guard.screen;
                        app_guard.select_next_nav_item(); // This changes app_guard.screen
                        let new_screen = app_guard.screen;

                        // Handle state changes when leaving a screen
                        handle_screen_exit(old_screen, new_screen, &mut app_guard);
                        // Handle state changes when entering a screen
                        handle_screen_enter(&mut app_guard);
                    },
                    _ => { // Delegate to active screen's handler if content pane is focused
                        if !app_guard.focus_on_navigation { // Content is focused
                            match app_guard.screen {
                                AppScreen::InterfaceSelection => {
                                    ui::interface_selection::handle_key_event(key.code, &mut app_guard);
                                },
                                AppScreen::PermissiveMode => {
                                    ui::permissive_mode::handle_key_event(key.code, &mut app_guard);
                                },
                                AppScreen::OutgoingRules | AppScreen::IncomingRules => {
                                    ui::rule_management::handle_key_event(key.code, &mut app_guard);
                                },
                                AppScreen::AppManagement => {
                                    ui::app_management::handle_key_event_with_modifiers(key.code, key.modifiers, &mut app_guard);
                                }
                                AppScreen::MainMenu => {
                                    // Main menu might have its own key events later, but for now, none.
                                },
                                AppScreen::Debug => {
                                    ui::state_view::handle_key_event(key.code, &mut app_guard);
                                }
                            }

                            // Global keybinds for content panes
                            if key.code == KeyCode::Char('p') && app_guard.rules_modified {
                                app_guard.send_rules_to_daemon();
                            }
                        } // End of if !app_guard.focus_on_navigation
                    }
                }
            }
        }
        if last_tick.elapsed() >= tick_rate {
            // Delegate updates to the active screen's state
            // Other screens might have their own updates here
            last_tick = Instant::now();

            // #182: optional 1 Hz auto-refresh while the state screen is
            // open (off by default; `a` toggles it). Pull-based only —
            // nothing is polled while the screen is closed.
            if app_guard.screen == AppScreen::Debug && app_guard.state_view.auto_refresh {
                let due = match app_guard.state_view.last_refresh {
                    Some(t) => t.elapsed() >= Duration::from_secs(1),
                    None => true,
                };
                if due {
                    app_guard.request_state();
                }
            }
        }
    }

    // Restore terminal
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen, crossterm::cursor::Show)?; // Ensure cursor is shown

    // 3. Send the shutdown signal
    println!("TUI exited. Shutting down ZMQ task...");
    shutdown_tx.send(()).unwrap();
    drop(to_zmq_tx); // This will cause the zmq_client_connection to exit its loop.

    //NOT WAITING ON THIS MEANS THAT THE ZMQ FUNCTION IS BEING FORCEFULLY SHUTDOWN
    //This is happening everywhere and needs to be fixed
    // 4. Wait for the ZMQ task to finish cleanly
    if let Err(e) = ipc_connection.await {
        eprintln!("ZMQ task did not shut down cleanly: {:?}", e);
    }

    Ok(())
}

/// Sends the appropriate ZMQ message when entering a new screen.
fn handle_screen_enter(app: &mut App) {
    match app.screen {
        AppScreen::InterfaceSelection => {
            // Send a interface request message to firewhal-kernel if screen is interface selection
            let request_message = FireWhalMessage::InterfaceRequest(firewhal_core::NetInterfaceRequest {
                source: "TUI".to_string(),
            });
            if let Some(zmq_sender) = &app.to_zmq_tx {
                if let Err(e) = zmq_sender.try_send(request_message) {
                    _ = &app.debug_print.add_message(format!("Failed to send InterfaceRequest message: {}", e));
                }
            } else { _ = &app.debug_print.add_message("Interface Selection found no zmq sender".to_string()); }
        }
        AppScreen::PermissiveMode => {
            let enable_message = FireWhalMessage::EnablePermissiveMode(firewhal_core::PermissiveModeEnable { component: ("TUI".to_string()) });
            if let Some(zmq_sender) = &app.to_zmq_tx {
                if let Err(e) = zmq_sender.try_send(enable_message) {
                    _ = &app.debug_print.add_message(format!("Failed to send EnablePermissiveMode message: {}", e));
                }
            } else { _ = &app.debug_print.add_message("Permissive Mode found no zmq sender".to_string()); }
        }
        AppScreen::MainMenu => {
            app.main_menu.reset_status_values();
            if let Some(zmq_sender) = &app.to_zmq_tx {
                if let Err(e) = zmq_sender.try_send(FireWhalMessage::Ping(firewhal_core::StatusPing { source: "TUI".to_string() })) {
                    _ = &app.debug_print.add_message(format!("Failed to send Ping message: {}", e));
                }
            } else { _ = &app.debug_print.add_message("Main Menu found no zmq sender".to_string()); }
        }
        AppScreen::OutgoingRules | AppScreen::IncomingRules => {
            // Send rule request to daemon
            if let Some(zmq_sender) = &app.to_zmq_tx {
                if let Err(e) = zmq_sender.try_send(FireWhalMessage::RulesRequest(firewhal_core::TUIRulesRequest { component: "TUI".to_string() })) {
                    _ = &app.debug_print.add_message(format!("Failed to send RuleRequest message: {}", e));
                }
            } else { _ = &app.debug_print.add_message("Found no zmq sender".to_string()); }
        }
        AppScreen::AppManagement => {
            if let Some(zmq_sender) = &app.to_zmq_tx {
                if let Err(e) = zmq_sender.try_send(FireWhalMessage::AppsRequest(firewhal_core::TUIAppsRequest { component: "TUI".to_string() })) {
                    _ = &app.debug_print.add_message(format!("Failed to send RuleRequest message: {}", e));
                }
            } else { _ = &app.debug_print.add_message("Found no zmq sender".to_string()); }
        }
        AppScreen::Debug => {
            // #182: pull the state snapshot on demand (kernel), plus a fresh
            // on-disk rules copy so the divergence check has both sides.
            app.request_state();
            if let Some(zmq_sender) = &app.to_zmq_tx {
                _ = zmq_sender.try_send(FireWhalMessage::RulesRequest(firewhal_core::TUIRulesRequest { component: "TUI".to_string() }));
            }
        }
        _ => {}
    }
}

/// Handles cleanup actions when navigating away from a screen.
fn handle_screen_exit(old_screen: AppScreen, new_screen: AppScreen, app: &mut App) {
    if old_screen == new_screen {
        return; // Didn't actually change screens
    }

    if old_screen == AppScreen::PermissiveMode {
        let disable_message = FireWhalMessage::DisablePermissiveMode(firewhal_core::PermissiveModeDisable { component: ("TUI".to_string()) });
        if let Some(zmq_sender) = &app.to_zmq_tx {
            if let Err(e) = zmq_sender.try_send(disable_message) {
                _ = &app.debug_print.add_message(format!("Failed to send DisablePermissiveMode message: {}", e));
            }
        }
    }
}