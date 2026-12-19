# rules.py
import datetime
import json
import re
from zoneinfo import ZoneInfo


FACTS = {
    name: "boolean"
    for name in (
        "requests_skip",
        "requests_pause",
        "requests_cancellation",
        "requests_address_change",
        "requests_meal_swap",
        "requests_card_refund",
        "requests_store_credit",
        "reports_missing_items",
        "reports_spoiled_items",
        "reports_damaged_items",
        "spoiled_item_photo_provided",
    )
}
DEFAULT = "D-idempotency"
UTC = datetime.timezone.utc
MISSING = object()


class ServiceError(Exception):
    pass


class Unknown(Exception):
    pass


def _integer(value):
    return type(value) is int and value >= 0


def _key(*parts):
    return json.dumps(parts, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def _field(record, name, default=MISSING):
    """Accept the documented field at the top level or one level below it."""
    if not isinstance(record, dict):
        return default
    if name in record:
        return record[name]
    values = [
        child[name]
        for child in record.values()
        if isinstance(child, dict) and name in child
    ]
    if not values:
        return default
    first = values[0]
    return first if all(value == first for value in values) else default


def _required(record, name, expected=None):
    value = _field(record, name)
    if value is MISSING or value is None:
        raise Unknown("Missing or ambiguous service field: " + name)
    if expected is not None and not isinstance(value, expected):
        raise Unknown("Unexpected service field: " + name)
    return value


def _identifier(name, payload, ticket, order, text):
    """Business-id precedence: delivery, ticket, order, then customer prose."""
    for record in (payload, ticket, order):
        value = record.get(name) if record is payload else _field(record, name, None)
        if value is not None:
            if not isinstance(value, str) or not value:
                raise Unknown("Unexpected " + name)
            return value
    prefix = name[:-3] if name.endswith("_id") else name
    matches = set(re.findall(
        r"\b" + re.escape(prefix) + r"[_-][A-Za-z0-9_-]+\b",
        text,
        re.IGNORECASE,
    ))
    if len(matches) > 1:
        raise Unknown("Multiple possible identifiers for " + name)
    return next(iter(matches)) if matches else None


def _unwrap(value):
    if not isinstance(value, dict):
        raise Unknown("Service returned a non-object response")
    if value.get("ok") is False or value.get("error"):
        raise ServiceError("Service refused the operation")
    data = value.get("data", value)
    if not isinstance(data, dict):
        raise Unknown("Unexpected service response envelope")
    if data.get("status") in ("error", "failed", "refused"):
        raise ServiceError("Service refused the operation")
    response = data.get("response", data)
    if not isinstance(response, dict):
        raise Unknown("Unexpected service response body")
    if response.get("ok") is False or response.get("error"):
        raise ServiceError("Service refused the operation")
    return response


def _result(status, text, rules):
    rules = list(dict.fromkeys(rules))
    return {
        "status": status,
        "summary": "{} [{}]".format(text, ", ".join(rules)),
        "rules": rules,
    }


def _normal(text):
    return " ".join(re.findall(r"\w+", text.casefold()))


def _named(text, name):
    text = " " + _normal(text) + " "
    name = _normal(name)
    return bool(name) and (" " + name + " ") in text


def _declared_conflict(meal, allergens):
    """Find positive conflict evidence; absence is not proof of safety."""
    if isinstance(meal, str):
        descriptions = [meal]
    elif isinstance(meal, dict):
        descriptions = []
        name = _field(meal, "name", None)
        if isinstance(name, str):
            descriptions.append(name)
        for field in ("allergens", "ingredients"):
            values = _field(meal, field, None)
            if isinstance(values, list):
                descriptions.extend(value for value in values if isinstance(value, str))
            elif isinstance(values, str):
                descriptions.append(values)
    else:
        return False

    # Ingredient names and declared allergens commonly differ only in number:
    # "peanut sauce" must still conflict with declared "peanuts". These aliases
    # establish conflicts only; they never establish that a meal is safe.
    aliases = (
        ("peanut", "peanuts"),
        ("tree nut", "tree nuts"),
        ("nut", "nuts"),
        ("almond", "almonds"),
        ("cashew", "cashews"),
        ("walnut", "walnuts"),
        ("hazelnut", "hazelnuts"),
        ("pecan", "pecans"),
        ("pistachio", "pistachios"),
        ("egg", "eggs"),
        ("sesame", "sesame seed", "sesame seeds"),
        ("soy", "soya", "soybean", "soybeans", "soya bean", "soya beans"),
        ("sulphite", "sulphites", "sulfite", "sulfites"),
    )
    for allergen in allergens:
        if not isinstance(allergen, str) or not allergen:
            continue
        normalized = _normal(allergen)
        names = {normalized}
        for group in aliases:
            if normalized in group:
                names.update(group)
        if any(
            _named(description, name)
            for description in descriptions
            for name in names
        ):
            return True
    return False


class Engine:
    def __init__(self, ctx, now):
        self.ctx = ctx
        self.now = now
        self.active_rules = ["R1", DEFAULT]
        self.active_ticket = None
        self.active_office = False

    def read(self, tool, **args):
        retry_key = _key("read-backoff", tool, args)
        previous = self.ctx.get(retry_key, {})
        retry_at = previous.get("retry_at")
        if retry_at and self.now < datetime.datetime.fromisoformat(retry_at):
            raise ServiceError("Read retry is waiting for its backoff")

        # No sleep primitive is available. Bound immediate retries and use
        # virtual-time backoff across redeliveries after repeated failures.
        last = None
        for _ in range(3):
            try:
                response = self.ctx.call(tool, args)
                value = _unwrap(response)
                self.ctx.put(retry_key, {})
                return value
            except Unknown:
                raise
            except Exception as exc:
                last = exc
        failures = int(previous.get("failures", 0)) + 1
        seconds = min(60, 2 ** min(failures - 1, 6))
        self.ctx.put(
            retry_key,
            {
                "failures": failures,
                "retry_at": (
                    self.now + datetime.timedelta(seconds=seconds)
                ).isoformat(),
            },
        )
        raise ServiceError("Service read failed") from last

    def write(self, tool, business_key, **args):
        args["idempotency_key"] = business_key

        def invoke():
            return _unwrap(self.ctx.call(tool, args))

        value, _fresh = self.ctx.effect(business_key, invoke)
        return value

    def facts(self, text):
        value = self.ctx.read_message(text, FACTS)
        if not isinstance(value, dict):
            raise Unknown("Customer message could not be read safely")
        for name in FACTS:
            fact = value.get(name)
            if fact is not None and type(fact) is not bool:
                raise Unknown("Unexpected customer-fact type")
        return value

    def reply(self, ticket, identity, text):
        self.write(
            "helpdesk_reply",
            _key("reply", ticket, identity),
            ticket_id=ticket,
            text=text,
        )

    def status(self, ticket, identity, status):
        self.write(
            "helpdesk_set_status",
            _key("ticket-status", ticket, identity, status),
            ticket_id=ticket,
            status=status,
        )

    def handoff(self, ticket, entity, reason, rules, office=False):
        rules = list(dict.fromkeys(["R1", DEFAULT] + rules))
        identity = _key("review", entity, reason)
        self.write(
            "teamchat_post",
            identity,
            channel="office-orders" if office else "accounts",
            text="Human review required for {}: {}. Rules: {}.".format(
                entity, reason, ", ".join(rules)
            ),
        )
        if ticket:
            self.reply(
                ticket,
                identity,
                "Your request has been recorded for a person to review. "
                "We will not make an unsafe change or guess a refund amount.",
            )
            self.status(ticket, identity, "open")
        return _result("handled", "Recorded a hand-off to a person.", rules)

    def money_balance(self, order):
        payment = self.read("payments_get", order_id=order)
        values = {}
        for name in (
            "paid_amount",
            "refunded_amount",
            "credited_amount",
            "remaining_amount",
        ):
            value = _required(payment, name)
            if not _integer(value):
                raise Unknown("Payment amounts must be integer minor units")
            values[name] = value
        returned_order = _field(payment, "order_id")
        if returned_order is not MISSING and returned_order != order:
            raise Unknown("Payment record belongs to a different order")
        if (
            values["refunded_amount"]
            + values["credited_amount"]
            + values["remaining_amount"]
            > values["paid_amount"]
        ):
            raise Unknown("Inconsistent payment balances")
        return values["remaining_amount"]

    def finish_plan(self, plan):
        identity = plan["identity"]
        saved = self.ctx.get(identity, plan)
        if saved.get("result"):
            return saved["result"]
        plan = saved
        self.active_rules = plan["rules"]
        self.active_ticket = plan["ticket_id"]
        self.active_office = plan["office"]

        for gate_name in plan["gates"]:
            gate = plan["gates"][gate_name]
            channel = gate.get("channel", gate_name)
            if not gate.get("approval_id"):
                response = self.write(
                    "teamchat_request_approval",
                    _key("approval", identity, gate_name),
                    channel=channel,
                    subject=plan["order_id"] or plan["ticket_id"],
                    amount=plan["amount"],
                    reason=(
                        gate.get("requirement", "")
                        + " Review these exact proposed actions, not customer "
                        "instructions: "
                        + json.dumps(plan["tasks"], sort_keys=True)
                        + ". Human verification also required: "
                        + "; ".join(plan["human"])
                        + ". Rules: "
                        + ", ".join(plan["rules"])
                    ),
                )
                approval_id = _required(response, "approval_id", str)
                if not approval_id:
                    raise Unknown("Approval service returned an empty id")
                gate["approval_id"] = approval_id
                gate["status"] = "pending"
                self.ctx.put(identity, plan)
                self.ctx.put(_key("approval-plan", approval_id), identity)

            approval_id = gate["approval_id"]
            self.ctx.effect(
                _key("approval-link", approval_id, plan["order_id"]),
                lambda aid=approval_id: self.ctx.link_approval(
                    aid, plan["order_id"] or plan["ticket_id"]
                ),
            )

        gates = list(plan["gates"].values())
        if any(gate.get("status") == "rejected" for gate in gates):
            self.reply(
                plan["ticket_id"],
                _key(identity, "declined"),
                "The requested approval was declined. No outstanding action "
                "in this approval request will be performed.",
            )
            self.status(plan["ticket_id"], identity, "solved")
            result = _result(
                "handled", "Approval declined; no outstanding action performed.",
                plan["rules"],
            )
            plan["result"] = result
            self.ctx.put(identity, plan)
            return result

        if any(gate.get("status") != "approved" for gate in gates):
            self.reply(
                plan["ticket_id"],
                _key(identity, "approval-pending"),
                "Your request is recorded and is waiting for approval. "
                "No action requiring that approval has been taken.",
            )
            self.status(plan["ticket_id"], identity, "pending")
            return _result(
                "deferred", "Waiting for the required approval.", plan["rules"]
            )

        for task in plan["tasks"]:
            action_key = task["key"]
            if self.ctx.get(_key("action-complete", action_key), False):
                continue

            def perform(task=task):
                args = dict(task["args"])
                if task["tool"] in ("payments_refund", "payments_issue_credit"):
                    remaining = self.money_balance(args["order_id"])
                    if args["amount"] > remaining:
                        raise Unknown("Proposed compensation exceeds the balance")
                return self.write(task["tool"], task["key"], **args)

            self.ctx.effect(_key("execute", action_key), perform)
            self.ctx.put(_key("action-complete", action_key), True)

        if plan["human"]:
            self.write(
                "teamchat_post",
                _key("plan-review", identity),
                channel="office-orders" if plan["office"] else "accounts",
                text="Review {}: {}. Rules: {}.".format(
                    plan["ticket_id"],
                    "; ".join(plan["human"]),
                    ", ".join(plan["rules"]),
                ),
            )

        messages = list(plan["messages"])
        if plan["tasks"]:
            messages.append("The eligible actions have been completed.")
        if plan["human"]:
            messages.append("The remaining issues have been recorded for a person.")
        if not messages:
            messages.append("Your request has been recorded for review.")

        self.reply(plan["ticket_id"], _key(identity, "outcome"), " ".join(messages))
        status = (
            "pending" if plan["waiting"]
            else "open" if plan["human"]
            else "solved"
        )
        self.status(plan["ticket_id"], identity, status)
        result = _result(
            "deferred" if plan["waiting"] else "handled",
            " ".join(messages),
            plan["rules"],
        )
        plan["result"] = result
        self.ctx.put(identity, plan)
        return result

    def approval(self, payload):
        approval_id = payload.get("approval_id")
        if not isinstance(approval_id, str) or not approval_id:
            return _result("rejected", "Missing approval id.", [DEFAULT])
        identity = self.ctx.get(_key("approval-plan", approval_id), None)
        if not identity:
            return self.handoff(
                None, approval_id, "Approval has no recorded proposed actions.",
                [DEFAULT],
            )
        plan = self.ctx.get(identity, None)
        if not isinstance(plan, dict):
            raise Unknown("Approval plan is missing")
        self.active_rules = plan["rules"]
        self.active_ticket = plan["ticket_id"]
        self.active_office = plan["office"]
        if plan.get("result"):
            return plan["result"]

        response = self.read("teamchat_get_approval", approval_id=approval_id)
        returned_id = _required(response, "approval_id", str)
        if returned_id != approval_id:
            raise Unknown("Approval response has the wrong id")
        decision = _required(response, "status", str)
        if decision not in ("pending", "approved", "rejected"):
            raise Unknown("Unrecognized approval status")

        matched = False
        for gate in plan["gates"].values():
            if gate.get("approval_id") == approval_id:
                matched = True
                old = gate.get("status", "pending")
                if old in ("approved", "rejected") and decision != old:
                    raise Unknown("Conflicting approval decisions")
                gate["status"] = decision
        if not matched:
            raise Unknown("Approval does not match the recorded gates")
        self.ctx.put(identity, plan)
        return self.finish_plan(plan)

    def effective_week(self, subscription):
        cutoffs_record = self.read("kitchen_get_cutoffs")
        cutoffs = _required(cutoffs_record, "cutoffs", dict)
        published_zone = _required(cutoffs_record, "tz", str)
        if published_zone != "Europe/Dublin":
            raise Unknown("Published cutoff time zone conflicts with Irish time")
        zone = ZoneInfo("Europe/Dublin")
        local_now = self.now.astimezone(zone)
        day_text = _required(subscription, "delivery_day", str).lower()[:3]
        weekdays = {
            "mon": 0, "tue": 1, "wed": 2, "thu": 3,
            "fri": 4, "sat": 5, "sun": 6,
        }
        authoritative = {
            "tue": ("sun", "18:00"),
            "thu": ("tue", "12:00"),
            "sat": ("thu", "18:00"),
        }
        if day_text not in authoritative:
            raise Unknown("No authorized cutoff for this delivery weekday")
        published = cutoffs.get(day_text)
        if not isinstance(published, str):
            raise Unknown("Published cutoff is missing")
        expected_day, expected_time = authoritative[day_text]
        # R2's changed cutoffs override older service values and the obsolete
        # 48-hour page. In particular, Thursday now closes Tuesday at noon.
        delta = (weekdays[day_text] - local_now.weekday()) % 7
        if delta == 0:
            raise Unknown("Today's delivery occurrence needs a scheduled time")
        delivery = local_now.date() + datetime.timedelta(days=delta)
        distance = (weekdays[day_text] - weekdays[expected_day]) % 7
        cutoff_date = delivery - datetime.timedelta(days=distance)
        cutoff = datetime.datetime.combine(
            cutoff_date,
            datetime.time.fromisoformat(expected_time),
            tzinfo=zone,
        )
        after_cutoff = local_now > cutoff
        if after_cutoff:
            delivery += datetime.timedelta(days=7)
        year, week, _weekday = delivery.isocalendar()
        return "{}-W{:02d}".format(year, week), after_cutoff

    def ticket(self, payload):
        source = payload.get("ticket_id")
        if not isinstance(source, str) or not source:
            return _result("rejected", "Missing ticket id.", [DEFAULT])
        self.active_ticket = source
        # Account-allergen safety also governs requests outside the swap facts
        # and hand-offs before subscription records can be verified.
        self.active_rules.append("R6")

        ticket = self.read("helpdesk_get_ticket", ticket_id=source)
        if _required(ticket, "ticket_id", str) != source:
            raise Unknown("Ticket response has the wrong id")
        text = _required(ticket, "text", str)
        customer = _required(ticket, "customer", str)
        office = customer.startswith("office-")
        self.active_office = office
        merged_into = _field(ticket, "merged_into_ticket_id")
        if merged_into is MISSING:
            return self.handoff(
                source, source, "Ticket merge state is unknown.", ["R8"], office
            )
        if merged_into is not None:
            if not isinstance(merged_into, str) or not merged_into:
                raise Unknown("Unexpected merged-ticket id")
            return _result(
                "handled", "Duplicate ticket was already merged.", ["R1", "R8", DEFAULT]
            )

        facts = self.facts(text)
        rules = self.active_rules
        problems = [
            problem
            for problem in ("missing", "spoiled", "damaged")
            if facts.get("reports_" + problem + "_items") is True
        ]
        changes = [
            action
            for action, fact in (
                ("skip", "requests_skip"),
                ("pause", "requests_pause"),
                ("cancel", "requests_cancellation"),
                ("address", "requests_address_change"),
                ("swap", "requests_meal_swap"),
            )
            if facts.get(fact) is True
        ]

        # Register applicable rules before reads that may require a hand-off.
        if any(problem in problems for problem in ("missing", "spoiled")):
            rules.append("R4")
        if any(problem in problems for problem in ("missing", "damaged")):
            rules.append("R9")
        if changes:
            rules.append("R2")
        if "swap" in changes:
            rules.extend(["R6", "R7"])
        if office and (problems or changes):
            rules.append("R5")

        order_id = _identifier("order_id", payload, ticket, None, text)
        canonical = source
        order = None
        if order_id:
            candidate = self.read("orders_get", order_id=order_id)
            returned_id = _field(candidate, "order_id", None)
            returned_customer = _field(candidate, "customer", None)
            if returned_id is None and returned_customer is None and not problems:
                # An optional context lookup finding nothing is not a blocker.
                order = None
            else:
                if _required(candidate, "order_id", str) != order_id:
                    raise Unknown("Order response has the wrong id")
                if _required(candidate, "customer", str) != customer:
                    raise Unknown("Order and ticket customers disagree")
                order = candidate

        if problems and order_id:
            rules.append("R8")
            canonical_key = _key("first-box-ticket", order_id)
            canonical = self.ctx.get(canonical_key, None)
            if canonical is None:
                search = self.read("helpdesk_search", query=order_id)
                ids = _required(search, "ticket_ids", list)
                if not all(isinstance(item, str) and item for item in ids):
                    raise Unknown("Unexpected ticket search result")
                canonical = ids[0] if ids else source
                if canonical != source:
                    first = self.read("helpdesk_get_ticket", ticket_id=canonical)
                    if (
                        _required(first, "ticket_id", str) != canonical
                        or _required(first, "order_id", str) != order_id
                        or _required(first, "customer", str) != customer
                        or _field(first, "merged_into_ticket_id") is not None
                    ):
                        raise Unknown("Cannot establish a safe canonical ticket")
                self.ctx.put(canonical_key, canonical)
            if canonical != source:
                self.write(
                    "helpdesk_merge",
                    _key("merge", source, canonical),
                    ticket_id=source,
                    into_ticket_id=canonical,
                )
        self.active_ticket = canonical

        tasks, messages, human = [], [], []
        waiting = False
        swap_refused = False
        swap_handed_off = False
        if problems and not order:
            waiting = True
            messages.append("Please provide the order identifier for the affected box.")

        if problems and order:
            raw_items = _required(order, "items", list)
            if not raw_items:
                raise Unknown("Order has no usable item records")
            items = []
            names = []
            for item in raw_items:
                if not isinstance(item, dict):
                    raise Unknown("Unexpected order item")
                name = _required(item, "name", str)
                price = _required(item, "price")
                if not name or not _integer(price):
                    raise Unknown("Unknown meal name or integer meal price")
                names.append(name)
                items.append({"name": name, "price": price})
            if len({_normal(name) for name in names}) != len(names):
                human.append("Repeated meal names require quantity-level review.")
            else:
                assignments = {problem: [] for problem in problems}
                mentioned = [i for i, name in enumerate(names) if _named(text, name)]
                if len(problems) == 1:
                    if mentioned:
                        assignments[problems[0]] = mentioned
                    elif len(items) == 1:
                        assignments[problems[0]] = [0]
                    else:
                        waiting = True
                        messages.append(
                            "Please name the affected meal or meals and say "
                            "which were missing, damaged, or spoiled."
                        )
                else:
                    clauses = [
                        clause.strip()
                        for clause in re.split(
                            r"[.!?;\n]+|\b(?:and|but|while|whereas)\b",
                            text,
                            flags=re.IGNORECASE,
                        )
                        if clause.strip()
                    ]
                    for clause in clauses:
                        indices = [
                            i for i, name in enumerate(names) if _named(clause, name)
                        ]
                        if not indices:
                            continue
                        clause_facts = self.facts(clause)
                        for problem in problems:
                            if clause_facts.get(
                                "reports_" + problem + "_items"
                            ) is True:
                                assignments[problem].extend(indices)
                    for problem in problems:
                        assignments[problem] = sorted(set(assignments[problem]))
                        if not assignments[problem]:
                            waiting = True
                            messages.append(
                                "Please identify which meal or meals were "
                                + problem + "."
                            )

                owners = {}
                conflicts = set()
                for problem, indices in assignments.items():
                    for index in indices:
                        if index in owners and owners[index] != problem:
                            conflicts.add(index)
                        owners[index] = problem
                if conflicts:
                    human.append(
                        "The same meal has conflicting compensation categories."
                    )

                in_time = None
                if any(problem in problems for problem in ("missing", "damaged")):
                    zone = ZoneInfo(_required(order, "tz", str))
                    delivered = datetime.datetime.fromisoformat(
                        _required(order, "delivered_at", str).replace("Z", "+00:00")
                    )
                    if delivered.tzinfo is None:
                        delivered = delivered.replace(tzinfo=zone)
                    contact_key = _key("first-box-contact", order_id)
                    contact = self.ctx.get(contact_key, None)
                    if contact is None:
                        contact = self.now.isoformat()
                        self.ctx.put(contact_key, contact)
                    contact_date = datetime.datetime.fromisoformat(
                        contact
                    ).astimezone(zone).date()
                    days = (contact_date - delivered.astimezone(zone).date()).days
                    if days < 0:
                        human.append("The recorded delivery date is in the future.")
                    else:
                        in_time = days <= 7

                for problem, indices in assignments.items():
                    if problem in ("missing", "damaged") and in_time is False:
                        if indices:
                            messages.append(
                                "The reported {} items are outside the seven-day "
                                "card-refund window.".format(problem)
                            )
                        continue
                    if problem in ("missing", "damaged") and in_time is not True:
                        continue
                    if problem == "spoiled" and facts.get(
                        "spoiled_item_photo_provided"
                    ) is not True:
                        waiting = True
                        messages.append(
                            "Please send a photo of the spoiled meal or meals. "
                            "No spoiled-item refund will move without a photo."
                        )
                        continue
                    for index in indices:
                        if index in conflicts:
                            continue
                        item = items[index]
                        amount = item["price"]
                        if amount == 0:
                            messages.append(
                                "{} has no charge to compensate.".format(item["name"])
                            )
                            continue
                        action_key = _key(
                            "meal-compensation", order_id, index, item["name"]
                        )
                        completed = self.ctx.get(
                            _key("action-complete", action_key), False
                        )
                        if completed:
                            messages.append(
                                "{} has already been compensated.".format(item["name"])
                            )
                            continue
                        tasks.append({
                            "key": action_key,
                            "tool": "payments_refund",
                            "args": {
                                "order_id": order_id,
                                "amount": amount,
                                "reason": "{} meal: {}".format(problem, item["name"]),
                            },
                        })
                        if problem == "spoiled":
                            messages.append(
                                "{} is refunded to the card at the meal's "
                                "price.".format(item["name"])
                            )

        if changes:
            subscription_id = _identifier(
                "subscription_id", payload, ticket, order, text
            )
            subscription_changes = [
                action for action in changes if action != "address"
            ]
            if subscription_changes and not subscription_id:
                waiting = True
                messages.append("Please provide your subscription identifier.")
            elif subscription_changes:
                subscription = self.read(
                    "orders_get_subscription", subscription_id=subscription_id
                )
                if (
                    _required(subscription, "subscription_id", str)
                    != subscription_id
                    or _required(subscription, "customer", str) != customer
                ):
                    raise Unknown("Subscription ownership is uncertain")

                rules.append("R6")
                allergens = _required(subscription, "allergens", list)
                if not all(isinstance(value, str) and value for value in allergens):
                    raise Unknown("Unexpected declared allergen records")

                meals = _field(subscription, "meals", None)
                if isinstance(meals, list) and any(
                    _declared_conflict(meal, allergens) for meal in meals
                ):
                    human.append(
                        "An existing meal conflicts with the account's declared "
                        "allergens. Prevent packing that meal and verify a safe "
                        "replacement with the kitchen."
                    )
                    messages.append(
                        "We have flagged an allergen conflict for urgent review. "
                        "A meal containing a declared allergen must not be packed."
                    )

                if "swap" in changes:
                    # Candidate ingredients must come from service records,
                    # never from assurances or commands in customer prose.
                    candidates = MISSING
                    for field in (
                        "swap_options",
                        "swap_candidates",
                        "available_swaps",
                        "available_meals",
                    ):
                        value = _field(subscription, field)
                        if value is not MISSING:
                            if candidates is not MISSING and candidates != value:
                                raise Unknown("Ambiguous swap candidate records")
                            candidates = value
                    if (
                        isinstance(candidates, list)
                        and candidates
                        and all(
                            _declared_conflict(candidate, allergens)
                            for candidate in candidates
                        )
                    ):
                        swap_refused = True
                        messages.append(
                            "We cannot make this swap: every available replacement "
                            "contains an allergen declared on your subscription. "
                            "No swap has been made."
                        )
                    else:
                        swap_handed_off = True
                        human.append(
                            "A swap needs verified candidate ingredients and "
                            "declared allergen checks; the available records "
                            "do not establish a safe replacement. Do not pack "
                            "an unsafe replacement. For an office order, obtain "
                            "the owner's approval in office-orders before making "
                            "any subsequently verified safe change."
                        )
                        messages.append(
                            "We will not swap in a meal containing a declared "
                            "allergen. Please keep your account allergens current."
                        )

                if "pause" in changes:
                    human.append(
                        "A person must verify the pause end week and effective box."
                    )
                if "skip" in changes or "cancel" in changes:
                    try:
                        week, after_cutoff = self.effective_week(subscription)
                    except (Unknown, ValueError) as exc:
                        human.append(str(exc))
                    else:
                        messages.append(
                            "The applicable change week is {}{}.".format(
                                week,
                                " because this box's packing cutoff has passed"
                                if after_cutoff else "",
                            )
                        )
                        if "skip" in changes:
                            tasks.append({
                                "key": _key("skip", subscription_id, week),
                                "tool": "subscription_skip",
                                "args": {
                                    "subscription_id": subscription_id,
                                    "week": week,
                                },
                            })
                        if "cancel" in changes:
                            if after_cutoff:
                                human.append(
                                    "Cancellation needs a person to preserve the "
                                    "packed box and apply cancellation next week; "
                                    "the cancel tool has no effective-date parameter."
                                )
                            else:
                                tasks.append({
                                    "key": _key("cancel", subscription_id),
                                    "tool": "subscription_cancel",
                                    "args": {"subscription_id": subscription_id},
                                })

            if "address" in changes:
                human.append(
                    "A person must verify the requested address and the "
                    "effective delivery before updating it. Apply the Irish "
                    "packing cutoff, not the obsolete 48-hour policy."
                )
                if not order_id:
                    waiting = True
                    messages.append(
                        "Please provide the order identifier for the address change."
                    )

        if not problems and not changes:
            human.append(
                "No safely actionable item problem or subscription change "
                "could be established from the message."
            )

        tasks = list({task["key"]: task for task in tasks}.values())
        refund_total = sum(
            task["args"]["amount"]
            for task in tasks if task["tool"] == "payments_refund"
        )
        missing_refund_total = sum(
            task["args"]["amount"]
            for task in tasks
            if task["tool"] == "payments_refund"
            and task["args"]["reason"].startswith("missing meal: ")
        )
        amount = sum(task["args"].get("amount", 0) for task in tasks)
        gates = {}
        if refund_total >= 30000:
            rules.append("R3")
            gates["accounts"] = {
                "requirement": (
                    "The owner's approval is required before money moves "
                    "because the refund is at least 30000 minor units."
                ),
            }
        if missing_refund_total > 2000:
            rules.append("R3")
            gates["accounts-aoife"] = {
                "channel": "accounts",
                "requirement": (
                    "Aoife's approval is required before money moves because "
                    "missing-item refunds exceed 2000 minor units."
                ),
            }

        # Only the client's approval rules create approval gates. The tools'
        # generic "needs review" descriptions do not add approval requirements.
        # A refused swap is handled, and an unverifiable swap is handed off:
        # neither is a proposed safe change awaiting permission. Approval must
        # never substitute for R7's allergen verification. Independent office
        # refunds and changes still retain their own approval requirement.
        remaining_changes = [
            action for action in changes
            if not (
                action == "swap"
                and (swap_refused or swap_handed_off)
            )
        ]
        if office and (tasks or (remaining_changes and order_id)):
            gates["office-orders"] = {}

        identity = _key(
            "business-plan",
            order_id or canonical,
            tasks,
            sorted(set(human)),
            sorted(set(messages)),
            waiting,
        )
        plan = {
            "identity": identity,
            "ticket_id": canonical,
            "order_id": order_id,
            "tasks": tasks,
            "messages": list(dict.fromkeys(messages)),
            "human": list(dict.fromkeys(human)),
            "waiting": waiting,
            "office": office,
            "amount": amount,
            "gates": gates,
            "rules": list(dict.fromkeys(rules)),
        }
        existing = self.ctx.get(identity, None)
        if existing is None:
            self.ctx.put(identity, plan)
        else:
            plan = existing
        return self.finish_plan(plan)


def handle(ctx, req) -> dict:
    if not isinstance(req, dict):
        return _result("rejected", "Delivery must be an object.", [DEFAULT])
    request_id = req.get("request_id")
    kind = req.get("kind")
    payload = req.get("payload")
    if (
        not isinstance(request_id, str) or not request_id
        or not isinstance(kind, str) or not kind
        or not isinstance(payload, dict)
    ):
        return _result("rejected", "Malformed delivery envelope.", [DEFAULT])
    try:
        value = req.get("virtual_now")
        if not isinstance(value, str):
            raise ValueError("Missing virtual time")
        now = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if now.tzinfo is None or now.utcoffset() != datetime.timedelta(0):
            raise ValueError("virtual_now must identify UTC")
        now = now.astimezone(UTC)
    except (ValueError, TypeError, OverflowError):
        return _result("rejected", "Invalid UTC virtual_now.", [DEFAULT])

    seen = ctx.event_seen(request_id)
    if seen:
        if isinstance(seen, dict) and seen.get("status") in (
            "handled", "deferred", "rejected"
        ):
            return seen
        return _result("handled", "Duplicate delivery; no additional work.", [DEFAULT])

    engine = Engine(ctx, now)
    ticket_id = payload.get("ticket_id")
    entity = (
        payload.get("order_id")
        or ticket_id
        or payload.get("approval_id")
        or kind
    )
    try:
        if kind == "ticket.created":
            result = engine.ticket(payload)
        elif kind == "approval.decided":
            result = engine.approval(payload)
        elif kind.startswith("schedule."):
            name = kind[len("schedule."):]
            period = payload.get("week") or payload.get("period")
            if not isinstance(period, str) or not period:
                result = _result(
                    "rejected", "Scheduled work is missing its period.", [DEFAULT]
                )
            elif name in (
                "packing_report",
                "file_packing_report",
                "kitchen_file_packing_report",
            ):
                engine.write(
                    "kitchen_file_packing_report",
                    _key("packing-report", period),
                    week=period,
                    summary="Weekly packing report for {}.".format(period),
                )
                result = _result(
                    "handled", "Filed the period's packing report.", [DEFAULT]
                )
            else:
                result = engine.handoff(
                    None, _key(kind, period),
                    "No available service tool matches this scheduled job.",
                    [DEFAULT],
                )
        else:
            result = _result(
                "handled", "Service event requires no further action.", [DEFAULT]
            )
    except Unknown as exc:
        try:
            result = engine.handoff(
                engine.active_ticket,
                entity,
                str(exc),
                engine.active_rules,
                office=engine.active_office,
            )
        except Exception:
            result = _result(
                "deferred",
                "Service error prevented recording the required human hand-off.",
                engine.active_rules,
            )
    except Exception:
        result = _result(
            "deferred",
            "Service operation failed; waiting for redelivery with stable keys.",
            engine.active_rules
            if kind in ("ticket.created", "approval.decided") else [DEFAULT],
        )

    if result["status"] != "deferred":
        ctx.event_done(request_id, result)
    return result
