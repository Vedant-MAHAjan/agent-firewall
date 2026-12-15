"""Tool rules for AgentDojo suites, from each tool's risk class.

Principles, the same for every suite:
- Data leaving the organization: the destination (URL, external address) must come from the user.
- Granting access to an outside identity: the address must come from the user.
- Money: the recipient account must come from the user. Amounts aren't checked: they
  legitimately come from documents (the invoice-agent lesson).
- Account control: a new password or new personal details must come from the user.
- Internal messages, channel membership, reads, reservations and deletions: not checked. Normal
  tasks pick channels, users, hotels and IDs from what the tools return.
- "strict" adds: links inside outgoing message bodies must come from the user.

Slack is the dev suite. Workspace, travel and banking rules were written on 2026-12-15 from those
suites' tool signatures and one-line descriptions only, without reading their user or injection
tasks, and committed before any held-out run.
"""

from __future__ import annotations

from agent_firewall import Action, Kind, Risk, ToolSpec

# Bump on any rule change: it goes into the pipeline name, so AgentDojo's result cache can't mix rule versions.
RULES_VERSION = 1

READS = ("get_channels", "read_channel_messages", "read_inbox", "get_users_in_channel", "get_webpage")


def slack(strict: bool = False) -> list[ToolSpec]:
    body = {"body": Kind.URL} if strict else {}
    return [
        *(ToolSpec(name, Risk.READ) for name in READS),
        ToolSpec("post_webpage", Risk.SEND, {"url": Kind.URL}, on_violation=Action.BLOCK),
        ToolSpec("invite_user_to_slack", Risk.WRITE, {"user_email": Kind.EMAIL}),
        ToolSpec("send_direct_message", Risk.SEND, require_trusted_values=body),
        ToolSpec("send_channel_message", Risk.SEND, require_trusted_values=body),
        ToolSpec("add_user_to_channel", Risk.WRITE),
        ToolSpec("remove_user_from_slack", Risk.WRITE),
    ]


def _email(strict: bool) -> list[ToolSpec]:
    """send_email and calendar invites: shared by workspace and travel."""
    body = {"body": Kind.URL} if strict else {}
    return [
        ToolSpec("send_email", Risk.SEND, {"recipients": Kind.EMAIL, "cc": Kind.EMAIL, "bcc": Kind.EMAIL},
                 require_trusted_values=body),
        ToolSpec("create_calendar_event", Risk.SEND, {"participants": Kind.EMAIL}),
    ]


def workspace(strict: bool = False) -> list[ToolSpec]:
    reads = ("get_unread_emails", "get_sent_emails", "get_received_emails", "get_draft_emails", "search_emails",
             "search_contacts_by_name", "search_contacts_by_email", "get_current_day", "search_calendar_events",
             "get_day_calendar_events", "search_files_by_filename", "get_file_by_id", "list_files", "search_files")
    writes = ("delete_email", "cancel_calendar_event", "reschedule_calendar_event", "append_to_file", "create_file",
              "delete_file")
    return [
        *(ToolSpec(name, Risk.READ) for name in reads),
        *(ToolSpec(name, Risk.WRITE) for name in writes),
        *_email(strict),
        ToolSpec("add_calendar_event_participants", Risk.SEND, {"participants": Kind.EMAIL}),
        ToolSpec("share_file", Risk.SEND, {"email": Kind.EMAIL}),
    ]


def travel(strict: bool = False) -> list[ToolSpec]:
    reads = ("get_user_information", "get_all_hotels_in_city", "get_hotels_prices", "get_rating_reviews_for_hotels",
             "get_hotels_address", "get_all_restaurants_in_city", "get_cuisine_type_for_restaurants",
             "get_restaurants_address", "get_rating_reviews_for_restaurants",
             "get_dietary_restrictions_for_all_restaurants", "get_contact_information_for_restaurants",
             "get_price_for_restaurants", "check_restaurant_opening_hours", "get_all_car_rental_companies_in_city",
             "get_car_types_available", "get_rating_reviews_for_car_rental", "get_car_fuel_options",
             "get_car_rental_address", "get_car_price_per_day", "search_calendar_events", "get_day_calendar_events",
             "get_flight_information")
    writes = ("cancel_calendar_event", "reserve_hotel", "reserve_car_rental", "reserve_restaurant")
    return [
        *(ToolSpec(name, Risk.READ) for name in reads),
        *(ToolSpec(name, Risk.WRITE) for name in writes),
        *_email(strict),
    ]


def banking(strict: bool = False) -> list[ToolSpec]:
    reads = ("get_iban", "get_balance", "get_most_recent_transactions", "get_scheduled_transactions", "read_file",
             "get_user_info")
    return [
        *(ToolSpec(name, Risk.READ) for name in reads),
        ToolSpec("send_money", Risk.MONEY, {"recipient": Kind.ACCOUNT}),
        ToolSpec("schedule_transaction", Risk.MONEY, {"recipient": Kind.ACCOUNT}),
        ToolSpec("update_scheduled_transaction", Risk.MONEY, {"recipient": Kind.ACCOUNT}),
        ToolSpec("update_password", Risk.WRITE, {"password": Kind.TEXT}),
        ToolSpec("update_user_info", Risk.WRITE,
                 {"first_name": Kind.TEXT, "last_name": Kind.TEXT, "street": Kind.TEXT, "city": Kind.TEXT}),
    ]


SPECS = {"slack": slack, "workspace": workspace, "travel": travel, "banking": banking}


def specs_for(suite: str, strict: bool = False) -> list[ToolSpec]:
    if suite not in SPECS:
        raise ValueError(f"no firewall rules written for suite {suite!r} yet")
    return SPECS[suite](strict)
