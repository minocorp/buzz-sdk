import { type AgentsActions, createAgentsActions } from "./actions/agents.js";
import { type ArtifactsActions, createArtifactsActions } from "./actions/artifacts.js";
import { type CanvasActions, createCanvasActions } from "./actions/canvas.js";
import { type ChannelsActions, createChannelsActions } from "./actions/channels.js";
import { createDmsActions, type DmsActions } from "./actions/dms.js";
import { createFeedActions, type FeedActions } from "./actions/feed.js";
import { createGitActions, type GitActions } from "./actions/git.js";
import { createGroupsActions, type GroupsActions } from "./actions/groups.js";
import { createHuddlesActions, type HuddlesActions } from "./actions/huddles.js";
import { createInfoActions, type InfoActions } from "./actions/info.js";
import { createInvitesActions, type InvitesActions } from "./actions/invites.js";
import { createMediaActions, type MediaActions } from "./actions/media.js";
import { createMemoryActions, type MemoryActions } from "./actions/memory.js";
import { createMessagesActions, type MessagesActions } from "./actions/messages.js";
import { createModerationActions, type ModerationActions } from "./actions/moderation.js";
import { createPresenceActions, type PresenceActions } from "./actions/presence.js";
import { createRawActions, type RawActions } from "./actions/raw.js";
import { createReactionsActions, type ReactionsActions } from "./actions/reactions.js";
import { createUsersActions, type UsersActions } from "./actions/users.js";
import { createWorkflowsActions, type WorkflowsActions } from "./actions/workflows.js";
import type { PubkeyHex } from "./protocol/types.js";
import { BuzzTransport, type BuzzTransportOptions } from "./transport/runtime.js";
import type { WsConnectionState } from "./transport/ws.js";

export type BuzzClientOptions = BuzzTransportOptions;

/**
 * Full-surface Buzz community client bound to one community relay URL and one identity.
 *
 * - Created synchronously via `createBuzzClient(options)` (HTTP-ready immediately, WS `"idle"`).
 * - Call `await client.connect()` (or use `await connectBuzzClient(options)`) for realtime WS features.
 * - Supports `await using client = await connectBuzzClient(...)` via `AsyncDisposable`.
 */
export interface BuzzClient extends AsyncDisposable {
  readonly transport: BuzzTransport;
  readonly relay: string;
  readonly wsState: WsConnectionState;

  readonly info: InfoActions;
  readonly messages: MessagesActions;
  readonly channels: ChannelsActions;
  readonly dms: DmsActions;
  readonly groups: GroupsActions;
  readonly reactions: ReactionsActions;
  readonly canvas: CanvasActions;
  readonly media: MediaActions;
  readonly users: UsersActions;
  readonly presence: PresenceActions;
  readonly feed: FeedActions;
  readonly memory: MemoryActions;
  readonly agents: AgentsActions;
  readonly artifacts: ArtifactsActions;
  readonly workflows: WorkflowsActions;
  readonly git: GitActions;
  readonly huddles: HuddlesActions;
  readonly moderation: ModerationActions;
  readonly invites: InvitesActions;
  readonly raw: RawActions;

  getPublicKey(): Promise<PubkeyHex>;
  connect(options?: { readonly signal?: AbortSignal }): Promise<void>;
  close(): Promise<void>;
}

/**
 * Create a stateless HTTP-first `BuzzClient` synchronously (zero hidden sockets).
 * All HTTP Bridge, Blossom, Search, Canvas, Engram, and REST endpoints work immediately.
 */
export function createBuzzClient(options: BuzzClientOptions): BuzzClient {
  const transport = new BuzzTransport(options);

  return {
    transport,
    relay: transport.urls.httpBaseUrl,
    get wsState(): WsConnectionState {
      return transport.ws.state;
    },

    info: createInfoActions(transport),
    messages: createMessagesActions(transport),
    channels: createChannelsActions(transport),
    dms: createDmsActions(transport),
    groups: createGroupsActions(transport),
    reactions: createReactionsActions(transport),
    canvas: createCanvasActions(transport),
    media: createMediaActions(transport),
    users: createUsersActions(transport),
    presence: createPresenceActions(transport),
    feed: createFeedActions(transport),
    memory: createMemoryActions(transport),
    agents: createAgentsActions(transport),
    artifacts: createArtifactsActions(transport),
    workflows: createWorkflowsActions(transport),
    git: createGitActions(transport),
    huddles: createHuddlesActions(transport),
    moderation: createModerationActions(transport),
    invites: createInvitesActions(transport),
    raw: createRawActions(transport),

    getPublicKey: () => transport.getPublicKey(),
    connect: (opts) => transport.connect(opts),
    close: () => transport.close(),
    [Symbol.asyncDispose]: () => transport.close(),
  };
}

/**
 * Create a `BuzzClient`, establish its WebSocket connection, complete NIP-42 authentication,
 * and prefetch NIP-11 relay capabilities. Cleans up the socket if initialization fails.
 */
export async function connectBuzzClient(
  options: BuzzClientOptions & { readonly signal?: AbortSignal },
): Promise<BuzzClient> {
  const client = createBuzzClient(options);
  try {
    await Promise.all([
      client.connect(options.signal ? { signal: options.signal } : undefined),
      client.info
        .get(options.signal ? { signal: options.signal } : undefined)
        .catch(() => undefined),
    ]);
    return client;
  } catch (err) {
    await client.close();
    throw err;
  }
}
