import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { AGGREGATE_CATEGORY_IDS } from '../shared/aggregate-analysis.ts'
import {
  aggregateRequestKey,
  aggregateResultFromWire,
  aggregateStartRequest
} from './aggregate-analysis-wire.ts'
import { AnalyticsReportStore } from './analytics-report-store.ts'
import {
  CHRONICLE_ALGORITHM_VERSION,
  CIRCLE_ALGORITHM_VERSION,
  GROUP_ANNUAL_ALGORITHM_VERSION,
  GROUPS_ANNUAL_ALGORITHM_VERSION,
  LEDGER_ALGORITHM_VERSION,
  MEDIA_ALGORITHM_VERSION,
  MOMENTS_ALGORITHM_VERSION,
  SHARES_ALGORITHM_VERSION,
  WORKLIFE_ALGORITHM_VERSION
} from './aggregate-extra-reports-wire.ts'

const encode = (value: unknown) => new TextEncoder().encode(JSON.stringify(value))
const zeroGrid = () => Array.from({ length: 7 }, () => Array.from({ length: 24 }, () => 0))
const zeroHeatmap = () => ({ weekday_hour_counts: zeroGrid(), peak: null })
const zeroCategories = () => AGGREGATE_CATEGORY_IDS.map(category => ({ category, messages: 0 }))
const yearMonths = (y: number) => Array.from({ length: 12 }, (_, i) => `${y}-${String(i + 1).padStart(2, '0')}`)
const yearBounds = (y: number) => ({
  utc_offset_minutes: 480,
  from_unix_ms: Date.UTC(y, 0, 1) - 480 * 60_000,
  to_unix_ms: Date.UTC(y + 1, 0, 1) - 480 * 60_000,
  year: y,
  all_time: false
})
const allTimeBounds = () => ({
  utc_offset_minutes: 480,
  from_unix_ms: null,
  to_unix_ms: null,
  year: null,
  all_time: true
})

test('extra report scopes map cleanly and validate target/exclusion rules', () => {
  assert.equal(aggregateStartRequest('acct', { scope: 'group_annual', conversationId: 'r1@chatroom' }).scope, 7)
  assert.equal(aggregateStartRequest('acct', { scope: 'groups_annual' }).scope, 8)
  assert.equal(aggregateStartRequest('acct', { scope: 'moments' }).scope, 9)
  assert.equal(aggregateStartRequest('acct', { scope: 'media', excludedConversationIds: ['x'] }).scope, 10)
  assert.equal(aggregateStartRequest('acct', { scope: 'ledger', excludedConversationIds: ['x'] }).scope, 11)
  assert.equal(aggregateStartRequest('acct', { scope: 'worklife', excludedConversationIds: ['x'] }).scope, 12)
  assert.equal(aggregateStartRequest('acct', { scope: 'chronicle' }).scope, 13)
  assert.equal(aggregateStartRequest('acct', { scope: 'shares' }).scope, 14)

  const circleReq = aggregateStartRequest('acct', { scope: 'circle', conversationIds: [' a ', 'b'] })
  assert.equal(circleReq.scope, 15)
  assert.deepEqual(circleReq.targetConversationIds, ['a', 'b'])

  const keyA = aggregateRequestKey('acct', { scope: 'circle', conversationIds: ['a', 'b'] }).key
  const keyB = aggregateRequestKey('acct', { scope: 'circle', conversationIds: ['a', 'c'] }).key
  assert.notEqual(keyA, keyB)

  // Backward compatibility: non-circle requests do not add targetConversationIds property
  assert.equal(Object.hasOwn(aggregateStartRequest('acct', { scope: 'annual' }), 'targetConversationIds'), false)

  for (const bad of [
    { scope: 'group_annual' },
    { scope: 'group_annual', conversationId: 'r1@chatroom', excludedConversationIds: ['a'] },
    { scope: 'groups_annual', excludedConversationIds: ['a'] },
    { scope: 'moments', conversationId: 'x' },
    { scope: 'circle', conversationIds: ['only_one'] },
    { scope: 'circle', conversationIds: ['a', 'a'] },
    { scope: 'circle', conversationIds: ['a', 'b', 'c', 'd', 'e', 'f'] },
    { scope: 'circle', conversationIds: ['a', 'b'], excludedConversationIds: ['c'] }
  ]) {
    assert.throws(() => aggregateStartRequest('acct', bad), /ANALYSIS_OPTIONS_INVALID/, JSON.stringify(bad))
  }
})

test('all 9 new report wire parsers decode valid payloads strictly', () => {
  const ga = aggregateResultFromWire(encode({
    algorithm_version: GROUP_ANNUAL_ALGORITHM_VERSION,
    ...yearBounds(2025),
    conversation_id: 'g1@chatroom',
    display_name: '测试群',
    conversations_failed: 0,
    truncated: false,
    overview: {
      total_messages: 3, my_messages: 1, my_share: 1 / 3, my_rank: 1, active_days: 1,
      distinct_senders: 2, first_message_unix_ms: 1000, last_message_unix_ms: 2000, categories: zeroCategories()
    },
    top_senders: [{ sender_id: 'me', messages: 1, is_self: true, share: 0.33, active_days: 1, night_messages: 0, emoji_count: 0, image_count: 0, red_packet_count: 0 }],
    heatmap: zeroHeatmap(),
    monthly: yearMonths(2025).map(month => ({ month, total: 0, mine: 0 })),
    busiest_day: null,
    streak: null,
    personas: { night_owl: null, topic_starter: null, emoji_king: null, red_packet_king: null },
    repeater: null,
    mentions: { mentions_to_me: 0, mentions_all: 0, top_mentioner_id: null, top_mentioner_count: 0 },
    phrases: [],
    my_phrases: []
  }))
  assert.equal(ga.groupAnnualReport?.conversationId, 'g1@chatroom')

  const gsa = aggregateResultFromWire(encode({
    algorithm_version: GROUPS_ANNUAL_ALGORITHM_VERSION,
    ...allTimeBounds(),
    overview: {
      groups_analyzed: 1, active_groups: 0, conversations_failed: 0, truncated: false,
      total_messages: 0, my_messages: 0, my_share: 0, active_days: 0,
      first_message_unix_ms: null, last_message_unix_ms: null, categories: zeroCategories()
    },
    top_groups: [], most_spoken_groups: [], lurker_groups: [],
    mentions: { mention_total: 0, mention_all_total: 0, top_groups: [], top_senders: [] },
    rhythm: { heatmap: zeroHeatmap(), monthly: [], workday_messages: 0, offhours_messages: 0, busiest_day: null },
    my_phrases: []
  }))
  assert.equal(gsa.groupsAnnualReport?.overview.groupsAnalyzed, 1)

  const mo = aggregateResultFromWire(encode({
    algorithm_version: MOMENTS_ALGORITHM_VERSION,
    ...allTimeBounds(),
    status: 'unavailable',
    overview: {
      total_posts: 0, active_days: 0, first_post_unix_ms: null, last_post_unix_ms: null,
      night_posts: 0, with_location_posts: 0, total_chars: 0, avg_chars: 0, longest_gap: null
    },
    post_types: [], heatmap: zeroHeatmap(), monthly: [], busiest_month: null, locations: [], phrases: [],
    interactions: {
      available: false, likes_received: 0, comments_received: 0, likes_given: 0, comments_given: 0,
      top_likers: [], top_commenters: [], top_liked_authors: []
    },
    highlights: { first_post: null, longest_post: null }
  }))
  assert.equal(mo.momentsReport?.status, 'unavailable')

  const md = aggregateResultFromWire(encode({
    algorithm_version: MEDIA_ALGORITHM_VERSION,
    ...allTimeBounds(),
    overview: {
      conversations_analyzed: 1, conversations_failed: 0, conversations_excluded: 0, truncated: false,
      total_media: 1, images: 0, voices: 0, videos: 0, emojis: 1, calls: 0, total_bytes: 0
    },
    emojis: {
      total: 1, sent: 1, received: 0, distinct_count: 1,
      top_emojis: [{ md5: 'abcd1234', count: 1, sent: 1, received: 0, preview_data_uri: 'data:image/png;base64,AA==' }],
      top_friends: []
    },
    voices: { total: 0, sent: 0, received: 0, total_duration_ms: 0, sent_duration_ms: 0, received_duration_ms: 0, long_voice_count: 0, longest_voice: null, top_friends: [] },
    calls: { total: 0, sent: 0, received: 0, night_calls: 0, top_friends: [] },
    visuals: { images_sent: 0, images_received: 0, videos_sent: 0, videos_received: 0, top_friends: [] },
    monthly: []
  }))
  assert.equal(md.mediaReport?.emojis.topEmojis[0].md5, 'abcd1234')

  const lg = aggregateResultFromWire(encode({
    algorithm_version: LEDGER_ALGORITHM_VERSION,
    ...allTimeBounds(),
    overview: {
      conversations_analyzed: 1, conversations_failed: 0, conversations_excluded: 0, truncated: false,
      transfer_sent_count: 1, transfer_received_count: 0, transfer_sent_cents: 52000, transfer_received_cents: 0,
      red_packet_sent_count: 0, red_packet_received_count: 0, red_packet_group_count: 0
    },
    highlights: { max_transfer: null, special_amounts: [{ label: '520 表白款', amount_cents: 52000, count: 1 }] },
    top_partners: [], top_red_packet_groups: [], top_blessings: [], monthly: [], peak_days: []
  }))
  assert.equal(lg.ledgerReport?.overview.transferSentCents, 52000)

  const wl = aggregateResultFromWire(encode({
    algorithm_version: WORKLIFE_ALGORITHM_VERSION,
    ...allTimeBounds(),
    overview: {
      conversations_analyzed: 1, conversations_failed: 0, conversations_excluded: 0, truncated: false,
      total_messages: 0, work_hours_messages: 0, after_hours_messages: 0, weekend_messages: 0, late_night_messages: 0,
      enterprise_friends: 0, enterprise_groups: 0, enterprise_messages: 0, group_mentions_total: 0, group_mentions_after_hours: 0
    },
    work_chats: [], after_hours_disturbers: [],
    files: { total_files: 0, sent_files: 0, received_files: 0, total_bytes: 0, by_extension: [], top_partners: [] },
    social_battery: {
      inbound_sessions: 0, replied_sessions: 0, unreplied_sessions: 0, reply_rate: null, fast_reply_rate: null,
      avg_reply_ms: null, monthly: [], lowest_battery_month: null, peak_battery_month: null
    },
    heatmap: zeroHeatmap()
  }))
  assert.equal(wl.workLifeReport?.overview.conversationsAnalyzed, 1)

  const ch = aggregateResultFromWire(encode({
    algorithm_version: CHRONICLE_ALGORITHM_VERSION,
    ...allTimeBounds(),
    overview: {
      conversations_analyzed: 1, conversations_failed: 0, conversations_excluded: 0, truncated: false,
      earliest_year: 2024, latest_year: 2025, active_years: 2, total_messages: 10, total_friends: 1,
      total_active_days: 5, peak_year: { year: 2025, messages: 6 }
    },
    years: [], evergreen_friends: [], rising_friends: [], rhythm_shift: null
  }))
  assert.equal(ch.chronicleReport?.overview.peakYear?.year, 2025)

  const sh = aggregateResultFromWire(encode({
    algorithm_version: SHARES_ALGORITHM_VERSION,
    ...allTimeBounds(),
    overview: {
      conversations_analyzed: 1, conversations_failed: 0, conversations_excluded: 0, truncated: false,
      total_shares: 0, links_count: 0, mini_programs_count: 0, locations_count: 0, pats_count: 0
    },
    links: { sent: 0, received: 0, top_platforms: [], top_friends: [] },
    mini_programs: { sent: 0, received: 0, top_apps: [] },
    locations: { sent: 0, received: 0, distinct_places: 0, top_places: [], top_friends: [] },
    pats: { total: 0, sent: 0, received: 0, group_pats: 0, top_partners: [] },
    monthly: []
  }))
  assert.equal(sh.sharesReport?.overview.totalShares, 0)

  const ci = aggregateResultFromWire(encode({
    algorithm_version: CIRCLE_ALGORITHM_VERSION,
    ...allTimeBounds(),
    overview: {
      member_count: 2, total_messages: 4, sent_messages: 2, received_messages: 2, active_days: 2,
      conversations_failed: 0, truncated: false
    },
    members: [
      {
        conversation_id: 'a', display_name: '甲', total_messages: 2, sent: 1, received: 1,
        words_mine: 4, words_peer: 4, active_days: 1, night_messages: 0, night_share: 0,
        starts_mine: 1, starts_peer: 0, rate_mine: 1, my_reply_avg_ms: null, peer_reply_avg_ms: null,
        longest_streak_days: 1, first_ever_unix_ms: 1000, peak_hour: 10, emoji_count: 0, voice_count: 0, image_count: 0
      },
      {
        conversation_id: 'b', display_name: '乙', total_messages: 2, sent: 1, received: 1,
        words_mine: 4, words_peer: 4, active_days: 1, night_messages: 0, night_share: 0,
        starts_mine: 0, starts_peer: 1, rate_mine: 0, my_reply_avg_ms: null, peer_reply_avg_ms: null,
        longest_streak_days: 1, first_ever_unix_ms: 2000, peak_hour: 11, emoji_count: 0, voice_count: 0, image_count: 0
      }
    ],
    awards: {
      most_messages: null, fastest_my_reply: null, fastest_peer_reply: null,
      most_night: null, longest_streak: null, most_balanced: null, earliest_known: null
    },
    monthly: [{ month: '2025-01', counts: [2, 2] }],
    shared_phrases: [{ text: '晚安', total: 4, member_count: 2 }]
  }))
  assert.equal(ci.circleReport?.members.length, 2)
  assert.equal(ci.circleReport?.sharedPhrases[0].text, '晚安')
})

test('extra report store roundtrip and strict security/shape rejections', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'weflow-extra-store-'))
  try {
    const store = new AnalyticsReportStore(dir)
    const req = { scope: 'circle' as const, conversationIds: ['a', 'b'] }
    const { accountId, key } = aggregateRequestKey('acct', req)
    const payload = encode({
      algorithm_version: CIRCLE_ALGORITHM_VERSION,
      ...allTimeBounds(),
      overview: { member_count: 2, total_messages: 0, sent_messages: 0, received_messages: 0, active_days: 0, conversations_failed: 0, truncated: false },
      members: [
        { conversation_id: 'a', display_name: '甲', total_messages: 0, sent: 0, received: 0, words_mine: 0, words_peer: 0, active_days: 0, night_messages: 0, night_share: 0, starts_mine: 0, starts_peer: 0, rate_mine: null, my_reply_avg_ms: null, peer_reply_avg_ms: null, longest_streak_days: 0, first_ever_unix_ms: null, peak_hour: null, emoji_count: 0, voice_count: 0, image_count: 0 },
        { conversation_id: 'b', display_name: '乙', total_messages: 0, sent: 0, received: 0, words_mine: 0, words_peer: 0, active_days: 0, night_messages: 0, night_share: 0, starts_mine: 0, starts_peer: 0, rate_mine: null, my_reply_avg_ms: null, peer_reply_avg_ms: null, longest_streak_days: 0, first_ever_unix_ms: null, peak_hour: null, emoji_count: 0, voice_count: 0, image_count: 0 }
      ],
      awards: { most_messages: null, fastest_my_reply: null, fastest_peer_reply: null, most_night: null, longest_streak: null, most_balanced: null, earliest_known: null },
      monthly: [],
      shared_phrases: []
    })
    assert.equal(await store.save(accountId, key, payload, 123456), true)
    const loaded = await store.load(accountId, req)
    assert.equal(loaded?.circleReport?.overview.memberCount, 2)
    assert.equal(await store.load(accountId, { scope: 'circle', conversationIds: ['a', 'c'] }), null)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }

  // Reject unsafe preview_data_uri (e.g. svg+xml / javascript)
  assert.throws(() => aggregateResultFromWire(encode({
    algorithm_version: MEDIA_ALGORITHM_VERSION,
    ...allTimeBounds(),
    overview: { conversations_analyzed: 1, conversations_failed: 0, conversations_excluded: 0, truncated: false, total_media: 1, images: 0, voices: 0, videos: 0, emojis: 1, calls: 0, total_bytes: 0 },
    emojis: { total: 1, sent: 1, received: 0, distinct_count: 1, top_emojis: [{ md5: 'abcd1234', count: 1, sent: 1, received: 0, preview_data_uri: 'data:image/svg+xml;base64,PHN2Zz4=' }], top_friends: [] },
    voices: { total: 0, sent: 0, received: 0, total_duration_ms: 0, sent_duration_ms: 0, received_duration_ms: 0, long_voice_count: 0, longest_voice: null, top_friends: [] },
    calls: { total: 0, sent: 0, received: 0, night_calls: 0, top_friends: [] },
    visuals: { images_sent: 0, images_received: 0, videos_sent: 0, videos_received: 0, top_friends: [] },
    monthly: []
  })), /ANALYSIS_REPORT_INVALID/)

  // Reject circle report with only 1 member
  assert.throws(() => aggregateResultFromWire(encode({
    algorithm_version: CIRCLE_ALGORITHM_VERSION,
    ...allTimeBounds(),
    overview: { member_count: 1, total_messages: 0, sent_messages: 0, received_messages: 0, active_days: 0, conversations_failed: 0, truncated: false },
    members: [{ conversation_id: 'a', display_name: '甲', total_messages: 0, sent: 0, received: 0, words_mine: 0, words_peer: 0, active_days: 0, night_messages: 0, night_share: 0, starts_mine: 0, starts_peer: 0, rate_mine: null, my_reply_avg_ms: null, peer_reply_avg_ms: null, longest_streak_days: 0, first_ever_unix_ms: null, peak_hour: null, emoji_count: 0, voice_count: 0, image_count: 0 }],
    awards: { most_messages: null, fastest_my_reply: null, fastest_peer_reply: null, most_night: null, longest_streak: null, most_balanced: null, earliest_known: null },
    monthly: [],
    shared_phrases: []
  })), /ANALYSIS_REPORT_INVALID/)
})

test('group annual report wire accepts optional display_name and rejects invalid types', () => {
  const base = {
    algorithm_version: GROUP_ANNUAL_ALGORITHM_VERSION,
    ...yearBounds(2025),
    conversation_id: 'g1@chatroom',
    display_name: '测试群',
    conversations_failed: 0,
    truncated: false,
    overview: {
      total_messages: 3, my_messages: 1, my_share: 1 / 3, my_rank: 2, active_days: 1,
      distinct_senders: 2, first_message_unix_ms: 1000, last_message_unix_ms: 2000, categories: zeroCategories()
    },
    top_senders: [
      { sender_id: 'wxid_u1', display_name: '群友甲', messages: 2, is_self: false, share: 2 / 3, active_days: 1, night_messages: 1, emoji_count: 1, image_count: 0, red_packet_count: 0 },
      { sender_id: 'me', messages: 1, is_self: true, share: 1 / 3, active_days: 1, night_messages: 0, emoji_count: 0, image_count: 0, red_packet_count: 0 }
    ],
    heatmap: zeroHeatmap(),
    monthly: yearMonths(2025).map(month => ({ month, total: 0, mine: 0 })),
    busiest_day: null,
    streak: null,
    personas: {
      night_owl: { sender_id: 'wxid_u1', display_name: '群友甲', messages: 1, total_night_messages: 1 },
      topic_starter: { sender_id: 'wxid_u1', display_name: '群友甲', starts: 1, total_bursts: 1 },
      emoji_king: { sender_id: 'wxid_u1', display_name: '群友甲', count: 1 },
      red_packet_king: null
    },
    repeater: null,
    mentions: { mentions_to_me: 0, mentions_all: 0, top_mentioner_id: null, top_mentioner_count: 0 },
    phrases: [],
    my_phrases: []
  }
  const parsed = aggregateResultFromWire(encode(base))
  assert.equal(parsed.groupAnnualReport?.topSenders[0].displayName, '群友甲')
  assert.equal(parsed.groupAnnualReport?.topSenders[1].displayName, undefined)
  assert.equal(parsed.groupAnnualReport?.personas.nightOwl?.displayName, '群友甲')
  assert.equal(parsed.groupAnnualReport?.personas.topicStarter?.displayName, '群友甲')
  assert.equal(parsed.groupAnnualReport?.personas.emojiKing?.displayName, '群友甲')

  assert.throws(() => aggregateResultFromWire(encode({
    ...base,
    top_senders: [{ ...base.top_senders[0], display_name: 123 }]
  })), /ANALYSIS_REPORT_INVALID/)
  assert.throws(() => aggregateResultFromWire(encode({
    ...base,
    personas: { ...base.personas, night_owl: { sender_id: 'wxid_u1', display_name: 42, messages: 1, total_night_messages: 1 } }
  })), /ANALYSIS_REPORT_INVALID/)
})
