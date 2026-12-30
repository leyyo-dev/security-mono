🟩 leyyo
🟩 security
🟩 audit
🟩 audit-trail
🟩 siem
🟩 stable

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: stable — follows semantic versioning from 1.0.

# @leyyo/security-audit

Records who did what to which record and how it ended, and hands it over **one way** to the
receivers the application attaches: an audit store, a SIEM. An event holds ids and names, never the
value of a field.

It is neither the log nor the history. A log line may be left out by its level or by sampling, so
no event goes through the logger; the history (`@leyyo/entity`) keeps what changed in a record,
this package who touched it, saw it or was refused.

Keeping the events, searching and sealing them, how long they stay and which of them raise an
alarm belong to the receiver.

## Setup

```bash
npm install @leyyo/core @leyyo/caller @leyyo/security-audit
```

Attach a receiver once at startup: an object, or a transport of leyyo, which sends the events on
the channel `audit.recorded` (signed with `HUB_REPORT_KEY` when it is set).

```ts
import { audit } from '@leyyo/security-audit';

audit.hook({
  recorded: async ({ service, run, events, lost }) => {
    await store.append(service, run, events, lost);
  },
});
```

A receiver that throws did not take the events: they are sent again as they were, so **one may come
twice**. Keep one per `id`. Several receivers may be attached; when one fails, all get the batch
again.

Nothing comes back from a receiver. What is recorded stands in the code only, so nobody can turn an
event off from outside. Without a receiver nothing is recorded, and the start warns when `@Audited`
is used (`leyyo.security.audit.unheard`).

## Recording

On a method of a service:

```ts
import { Audited } from '@leyyo/security-audit';

@Injectable()
class OrderService {
  @Audited('order.export', {
    kind: 'export',
    permission: 'orders:export',
    records: ([ids]) => (ids as string[]).map((id) => ({ entity: 'shop.Order', id })),
  })
  async export(ids: string[]): Promise<Csv> {}

  @Audited('secret.reveal', {
    before: true,
    records: ([id]) => [{ entity: 'shop.Key', id: String(id) }],
  })
  async reveal(id: string): Promise<string> {}
}
```

- The event tells how the call ended: `succeeded`, `failed` (with the name of the error) or
  `refused` (401, 403, 429).
- **`before: true`** is for what cannot be taken back once seen. A `started` event is written first;
  when it cannot be written the method does not run and the call ends with `AuditUnavailableError`
  (503). A second event with `startedId` tells the end. The method must return a promise.
- A `records` function that throws costs only the names, as the work is done; with `before` it
  refuses the call.
- Only instance methods, called on the instance (a method interceptor of `@leyyo/core`).

In code:

```ts
audit.record({
  action: 'order.cancel',
  records: [{ entity: 'shop.Order', id }],
  reason: 'case 12',
});
await audit.write({ action: 'file.hand-out', records }); // now, or an AuditUnavailableError
```

`audit.record` never fails or delays the call. An action is in dot case. An event names at most 1000
records; `recordCount` tells how many there were.

### Refused calls

From the first receiver on, every call a handler ends with 401, 403 or 429 is an event
`access.refuse`, without code of the application. Equal ones (status, error, handler, caller and
address) of a second are one event with `count` and `lastAt`. At most 1000 different ones are counted
at a time; past that they are counted per handler, without the caller. They wait apart from the
other events, so an attack neither fills the memory nor pushes out what people did. On an isolate
host (an edge runtime) every call hands over its own events, so equal ones are not folded there.

### Sign-ins and settings

What the packages of leyyo tell through `auditSignal` of `@leyyo/core` is recorded too, without code
of the application:

| `action`                                                                         | `kind`      | From                                                                                                                                                   |
| -------------------------------------------------------------------------------- | ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `user.sign-in`                                                                   | `sign-in`   | `sessions.signIn(...)`, once the session is stored; a sign-in `@leyyo/security-passport` refused or could not finish (`target: 'passport.<strategy>'`) |
| `user.sign-out`                                                                  | `sign-out`  | the session of a user ended with `destroy()`                                                                                                           |
| `user.sign-out-everywhere`                                                       | `sign-out`  | `userSignOut.everywhere(userId)`                                                                                                                       |
| `config.change`, `log-level.change`, `error-report.change`, `error-watch.change` | `configure` | a change of the hub (`@leyyo/app-hub`); `fields` names the keys, never a value                                                                         |

A service that signs in with its own passwords or answers a token without a session records that
itself: `audit.record({ action: 'user.sign-in', kind: 'sign-in', outcome: 'refused' })`.

## The event

| Field                  | What                                                                                                                   |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `id`                   | a UUID; a receiver keeps one of each                                                                                   |
| `sequence`             | its number within `run` (the process); a gap is a lost event                                                           |
| `action`, `outcome`    | what, and how it ended: `started`, `succeeded`, `failed`, `refused`                                                    |
| `kind`                 | the sort of work, for a receiver to map: `read`, `update`, `export`, `reveal`, `access`, ... (`AuditKindItems`)        |
| `at`                   | when, ISO 8601 in UTC                                                                                                  |
| `by`                   | `{ user, actor, client, tenant, session }` of `caller`; `actor` acts for the user, `session` is a digest, never the id |
| `address`              | the address of the call (`caller.ip`)                                                                                  |
| `records`, `fields`    | the records and the names of the fields                                                                                |
| `permission`, `reason` | by which permission, and why                                                                                           |
| `context`, `target`    | the kind of the call and `Class.member`                                                                                |
| `error`, `status`      | the name of the error and the status of a refusal                                                                      |
| `correlationId`        | the id of the call                                                                                                     |

`by` and `address` are personal data: the receiver needs a retention time for them.

## Nothing gets lost

Events wait in the process at most a second and are handed over together, outside the call. While no
receiver can be reached they are tried again every 5 seconds; past `SECURITY_AUDIT_MAX_WAITING` the
oldest are dropped. The loss is logged, counted (`audit.health`, `audit_events_lost_total`) and told
to the receiver (`lost`). A drain and a shutdown hand over the rest. A process that is killed loses
what still waited, at most the last second.

What must survive that goes through an outbox (`@leyyo/outbox`):

```ts
import { auditOutbox } from '@leyyo/security-audit/outbox';

auditOutbox.use(); // the outbox `main`; attach it on a store of the database

await audit.in(tx).record({ action: 'order.approve', records }); // with the change, or not at all
```

`@Audited` on a method that returns a promise and `audit.write` then use it too, outside the
transaction of the method. An event in the outbox waits until a receiver took it. It has no
`sequence`.

## Settings

| Key                          | Default | What                                                |
| ---------------------------- | ------- | --------------------------------------------------- |
| `SECURITY_AUDIT_ADDRESS`     | `true`  | `false`: events do not tell the address of the call |
| `SECURITY_AUDIT_MAX_WAITING` | `10000` | the most events kept in the process                 |

## Metrics

`audit_events_written_total`, `audit_events_write_failures_total`, `audit_events_lost_total`.
