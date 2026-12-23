import type {
  CircleAwardWinner,
  GroupsAnnualGroupRow,
  MomentHighlight,
  ReportPhrase,
  WeFlowLiteChronicleReport,
  WeFlowLiteCircleReport,
  WeFlowLiteGroupAnnualReport,
  WeFlowLiteGroupsAnnualReport,
  WeFlowLiteLedgerReport,
  WeFlowLiteMediaReport,
  WeFlowLiteMomentsReport,
  WeFlowLiteSharesReport,
  WeFlowLiteWorkLifeReport,
  WorkLifeChatRow
} from '../shared/annual-reports.ts'
import {
  MAX_DISPLAY_NAME,
  MAX_MONTHS,
  boolean,
  categories,
  codePoints,
  count,
  date,
  dateRun,
  friend,
  heatmap,
  id,
  invalid,
  list,
  month,
  monthSeries,
  nullable,
  nullableMs,
  object,
  positive,
  ratio,
  replyMs,
  reportPeriod,
  text
} from './aggregate-wire-fields.ts'

export const GROUP_ANNUAL_ALGORITHM_VERSION = 'alpha-group-annual-v1'
export const GROUPS_ANNUAL_ALGORITHM_VERSION = 'alpha-groups-annual-v1'
export const MOMENTS_ALGORITHM_VERSION = 'alpha-moments-v1'
export const MEDIA_ALGORITHM_VERSION = 'alpha-media-v1'
export const LEDGER_ALGORITHM_VERSION = 'alpha-ledger-v1'
export const WORKLIFE_ALGORITHM_VERSION = 'alpha-worklife-v1'
export const CHRONICLE_ALGORITHM_VERSION = 'alpha-chronicle-v1'
export const SHARES_ALGORITHM_VERSION = 'alpha-shares-v1'
export const CIRCLE_ALGORITHM_VERSION = 'alpha-circle-v1'

export const MIN_CIRCLE_CONVERSATIONS = 2
export const MAX_CIRCLE_CONVERSATIONS = 5
const MAX_DATA_URI_LEN = 1_200_000
const SAFE_IMAGE_DATA_URI = /^data:image\/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$/u

const nullableText = (value: unknown, max: number) => nullable(value, raw => text(raw, max))
const optionalDisplayName = (value: unknown): string | undefined => value === undefined || value === null ? undefined : text(value, MAX_DISPLAY_NAME)
const nullableId = (value: unknown) => nullable(value, id)
const nullableReplyMs = (value: unknown) => nullable(value, replyMs)
const nullableRatio = (value: unknown) => nullable(value, ratio)
const nullableHour = (value: unknown) => nullable(value, raw => {
  const hour = count(raw)
  return hour <= 23 ? hour : invalid()
})
const yearNum = (value: unknown) => {
  const y = count(value)
  return y >= 1970 && y <= 9999 ? y : invalid()
}
const nonNegNumber = (value: unknown) => typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : invalid()

const phrases = (value: unknown, max = 32): ReportPhrase[] => list(value, max).map(raw => {
  const item = object(raw)
  return { text: codePoints(item.text, 200, 1), count: positive(item.count) }
})

const safePreviewDataUri = (value: unknown): string | null => nullable(value, raw => {
  if (typeof raw !== 'string' || raw.length > MAX_DATA_URI_LEN || !SAFE_IMAGE_DATA_URI.test(raw)) return invalid()
  return raw
})

const groupsRow = (raw: unknown): GroupsAnnualGroupRow => {
  const item = object(raw)
  return {
    ...friend(item),
    messages: count(item.messages),
    mine: count(item.mine),
    activeDays: count(item.active_days),
    distinctSenders: count(item.distinct_senders),
    myRank: nullable(item.my_rank, positive),
    workdayShare: ratio(item.workday_share)
  }
}

const workLifeChatRow = (raw: unknown): WorkLifeChatRow => {
  const item = object(raw)
  return {
    ...friend(item),
    isGroup: boolean(item.is_group),
    isEnterprise: boolean(item.is_enterprise),
    totalMessages: count(item.total_messages),
    workHoursShare: ratio(item.work_hours_share),
    afterHoursMessages: count(item.after_hours_messages)
  }
}

const momentHighlight = (raw: unknown): MomentHighlight => {
  const item = object(raw)
  return {
    date: date(item.date),
    contentType: count(item.content_type),
    snippet: codePoints(item.snippet, 220),
    location: text(item.location, 200)
  }
}

const awardWinner = (value: unknown): CircleAwardWinner => nullable(value, raw => {
  const item = object(raw)
  return { ...friend(item), valueNumber: nonNegNumber(item.value_number) }
})

const rankedUsernames = (value: unknown, max = 10) => list(value, max).map(raw => {
  const item = object(raw)
  return { username: id(item.username), count: positive(item.count) }
})

/* -------------------------------------------------------------------------- */
/* 1. 单群年度报告                                                             */
/* -------------------------------------------------------------------------- */

export function groupAnnualReportFromWire(report: Record<string, unknown>): WeFlowLiteGroupAnnualReport {
  if (report.algorithm_version !== GROUP_ANNUAL_ALGORITHM_VERSION) invalid()
  const period = reportPeriod(report)
  const overview = object(report.overview)
  const personas = object(report.personas)
  const mentions = object(report.mentions)
  const monthly = list(report.monthly, MAX_MONTHS).map(raw => {
    const item = object(raw)
    return { month: month(item.month), total: count(item.total), mine: count(item.mine) }
  })
  monthSeries(monthly.map(item => item.month), period.year)
  return {
    algorithmVersion: GROUP_ANNUAL_ALGORITHM_VERSION,
    ...period,
    conversationId: id(report.conversation_id),
    displayName: text(report.display_name, MAX_DISPLAY_NAME),
    conversationsFailed: count(report.conversations_failed),
    truncated: boolean(report.truncated),
    overview: {
      totalMessages: count(overview.total_messages),
      myMessages: count(overview.my_messages),
      myShare: ratio(overview.my_share),
      myRank: nullable(overview.my_rank, positive),
      activeDays: count(overview.active_days),
      distinctSenders: count(overview.distinct_senders),
      firstMessageUnixMs: nullableMs(overview.first_message_unix_ms),
      lastMessageUnixMs: nullableMs(overview.last_message_unix_ms),
      categories: categories(overview.categories, item => ({ messages: count(item.messages) }))
    },
    topSenders: list(report.top_senders, 50).map(raw => {
      const item = object(raw)
      const displayName = optionalDisplayName(item.display_name)
      return {
        senderId: id(item.sender_id),
        ...(displayName !== undefined ? { displayName } : {}),
        messages: count(item.messages),
        isSelf: boolean(item.is_self),
        share: ratio(item.share),
        activeDays: count(item.active_days),
        nightMessages: count(item.night_messages),
        emojiCount: count(item.emoji_count),
        imageCount: count(item.image_count),
        redPacketCount: count(item.red_packet_count)
      }
    }),
    heatmap: heatmap(report.heatmap),
    monthly,
    busiestDay: nullable(report.busiest_day, raw => {
      const item = object(raw)
      return {
        date: date(item.date),
        messages: positive(item.messages),
        topSenderId: nullableId(item.top_sender_id),
        topSenderMessages: count(item.top_sender_messages)
      }
    }),
    streak: nullable(report.streak, raw => dateRun(object(raw))),
    personas: {
      nightOwl: nullable(personas.night_owl, raw => {
        const item = object(raw)
        const displayName = optionalDisplayName(item.display_name)
        return { senderId: id(item.sender_id), ...(displayName !== undefined ? { displayName } : {}), messages: positive(item.messages), totalNightMessages: count(item.total_night_messages) }
      }),
      topicStarter: nullable(personas.topic_starter, raw => {
        const item = object(raw)
        const displayName = optionalDisplayName(item.display_name)
        return { senderId: id(item.sender_id), ...(displayName !== undefined ? { displayName } : {}), starts: positive(item.starts), totalBursts: count(item.total_bursts) }
      }),
      emojiKing: nullable(personas.emoji_king, raw => {
        const item = object(raw)
        const displayName = optionalDisplayName(item.display_name)
        return { senderId: id(item.sender_id), ...(displayName !== undefined ? { displayName } : {}), count: positive(item.count) }
      }),
      redPacketKing: nullable(personas.red_packet_king, raw => {
        const item = object(raw)
        const displayName = optionalDisplayName(item.display_name)
        return { senderId: id(item.sender_id), ...(displayName !== undefined ? { displayName } : {}), count: positive(item.count) }
      })
    },
    repeater: nullable(report.repeater, raw => {
      const item = object(raw)
      return {
        text: codePoints(item.text, 120, 1),
        maxChain: positive(item.max_chain),
        totalRepeats: positive(item.total_repeats),
        topRepeaterId: nullableId(item.top_repeater_id),
        topRepeaterCount: count(item.top_repeater_count)
      }
    }),
    mentions: {
      mentionsToMe: count(mentions.mentions_to_me),
      mentionsAll: count(mentions.mentions_all),
      topMentionerId: nullableId(mentions.top_mentioner_id),
      topMentionerCount: count(mentions.top_mentioner_count)
    },
    phrases: phrases(report.phrases, 24),
    myPhrases: phrases(report.my_phrases, 12)
  }
}

/* -------------------------------------------------------------------------- */
/* 2. 全群聊年度报告                                                           */
/* -------------------------------------------------------------------------- */

export function groupsAnnualReportFromWire(report: Record<string, unknown>): WeFlowLiteGroupsAnnualReport {
  if (report.algorithm_version !== GROUPS_ANNUAL_ALGORITHM_VERSION) invalid()
  const period = reportPeriod(report)
  const overview = object(report.overview)
  const mentions = object(report.mentions)
  const rhythm = object(report.rhythm)
  const monthly = list(rhythm.monthly, MAX_MONTHS).map(raw => {
    const item = object(raw)
    return { month: month(item.month), total: count(item.total), mine: count(item.mine) }
  })
  monthSeries(monthly.map(item => item.month), period.year)
  return {
    algorithmVersion: GROUPS_ANNUAL_ALGORITHM_VERSION,
    ...period,
    overview: {
      groupsAnalyzed: count(overview.groups_analyzed),
      activeGroups: count(overview.active_groups),
      conversationsFailed: count(overview.conversations_failed),
      truncated: boolean(overview.truncated),
      totalMessages: count(overview.total_messages),
      myMessages: count(overview.my_messages),
      myShare: ratio(overview.my_share),
      activeDays: count(overview.active_days),
      firstMessageUnixMs: nullableMs(overview.first_message_unix_ms),
      lastMessageUnixMs: nullableMs(overview.last_message_unix_ms),
      categories: categories(overview.categories, item => ({ messages: count(item.messages) }))
    },
    topGroups: list(report.top_groups, 20).map(groupsRow),
    mostSpokenGroups: list(report.most_spoken_groups, 20).map(groupsRow),
    lurkerGroups: list(report.lurker_groups, 20).map(groupsRow),
    mentions: {
      mentionTotal: count(mentions.mention_total),
      mentionAllTotal: count(mentions.mention_all_total),
      topGroups: list(mentions.top_groups, 20).map(raw => {
        const item = object(raw)
        return { ...friend(item), mentions: count(item.mentions), mentionsAll: count(item.mentions_all) }
      }),
      topSenders: list(mentions.top_senders, 20).map(raw => {
        const item = object(raw)
        return { senderId: id(item.sender_id), count: positive(item.count) }
      })
    },
    rhythm: {
      heatmap: heatmap(rhythm.heatmap),
      monthly,
      workdayMessages: count(rhythm.workday_messages),
      offhoursMessages: count(rhythm.offhours_messages),
      busiestDay: nullable(rhythm.busiest_day, raw => {
        const item = object(raw)
        return {
          date: date(item.date),
          messages: positive(item.messages),
          topGroup: nullable(item.top_group, g => {
            const gi = object(g)
            return { ...friend(gi), messages: positive(gi.messages) }
          })
        }
      })
    },
    myPhrases: phrases(report.my_phrases, 16)
  }
}

/* -------------------------------------------------------------------------- */
/* 3. 朋友圈年度报告                                                           */
/* -------------------------------------------------------------------------- */

export function momentsReportFromWire(report: Record<string, unknown>): WeFlowLiteMomentsReport {
  if (report.algorithm_version !== MOMENTS_ALGORITHM_VERSION) invalid()
  const period = reportPeriod(report)
  const status = report.status === 'ok' || report.status === 'unavailable' ? report.status : invalid()
  const overview = object(report.overview)
  const interactions = object(report.interactions)
  const highlights = object(report.highlights)
  const monthly = list(report.monthly, MAX_MONTHS).map(raw => {
    const item = object(raw)
    return { month: month(item.month), posts: count(item.posts) }
  })
  monthSeries(monthly.map(item => item.month), period.year)
  return {
    algorithmVersion: MOMENTS_ALGORITHM_VERSION,
    ...period,
    status,
    overview: {
      totalPosts: count(overview.total_posts),
      activeDays: count(overview.active_days),
      firstPostUnixMs: nullableMs(overview.first_post_unix_ms),
      lastPostUnixMs: nullableMs(overview.last_post_unix_ms),
      nightPosts: count(overview.night_posts),
      withLocationPosts: count(overview.with_location_posts),
      totalChars: count(overview.total_chars),
      avgChars: nonNegNumber(overview.avg_chars),
      longestGap: nullable(overview.longest_gap, raw => dateRun(object(raw)))
    },
    postTypes: list(report.post_types, 256).map(raw => {
      const item = object(raw)
      return { contentType: count(item.content_type), count: positive(item.count) }
    }),
    heatmap: heatmap(report.heatmap),
    monthly,
    busiestMonth: nullable(report.busiest_month, raw => {
      const item = object(raw)
      return { month: month(item.month), posts: positive(item.posts) }
    }),
    locations: list(report.locations, 20).map(raw => {
      const item = object(raw)
      return { label: codePoints(item.label, 120, 1), count: positive(item.count) }
    }),
    phrases: phrases(report.phrases, 24),
    interactions: {
      available: boolean(interactions.available),
      likesReceived: count(interactions.likes_received),
      commentsReceived: count(interactions.comments_received),
      likesGiven: count(interactions.likes_given),
      commentsGiven: count(interactions.comments_given),
      topLikers: rankedUsernames(interactions.top_likers),
      topCommenters: rankedUsernames(interactions.top_commenters),
      topLikedAuthors: rankedUsernames(interactions.top_liked_authors)
    },
    highlights: {
      firstPost: nullable(highlights.first_post, momentHighlight),
      longestPost: nullable(highlights.longest_post, momentHighlight)
    }
  }
}

/* -------------------------------------------------------------------------- */
/* 4. 年度表情包与多媒体报告                                                    */
/* -------------------------------------------------------------------------- */

export function mediaReportFromWire(report: Record<string, unknown>): WeFlowLiteMediaReport {
  if (report.algorithm_version !== MEDIA_ALGORITHM_VERSION) invalid()
  const period = reportPeriod(report)
  const overview = object(report.overview)
  const emojis = object(report.emojis)
  const voices = object(report.voices)
  const calls = object(report.calls)
  const visuals = object(report.visuals)
  const monthly = list(report.monthly, MAX_MONTHS).map(raw => {
    const item = object(raw)
    return {
      month: month(item.month),
      images: count(item.images),
      voices: count(item.voices),
      videos: count(item.videos),
      emojis: count(item.emojis),
      calls: count(item.calls)
    }
  })
  monthSeries(monthly.map(item => item.month), period.year)
  return {
    algorithmVersion: MEDIA_ALGORITHM_VERSION,
    ...period,
    overview: {
      conversationsAnalyzed: count(overview.conversations_analyzed),
      conversationsFailed: count(overview.conversations_failed),
      conversationsExcluded: count(overview.conversations_excluded),
      truncated: boolean(overview.truncated),
      totalMedia: count(overview.total_media),
      images: count(overview.images),
      voices: count(overview.voices),
      videos: count(overview.videos),
      emojis: count(overview.emojis),
      calls: count(overview.calls),
      totalBytes: count(overview.total_bytes)
    },
    emojis: {
      total: count(emojis.total),
      sent: count(emojis.sent),
      received: count(emojis.received),
      distinctCount: count(emojis.distinct_count),
      topEmojis: list(emojis.top_emojis, 16).map(raw => {
        const item = object(raw)
        return {
          md5: text(item.md5, 64),
          count: positive(item.count),
          sent: count(item.sent),
          received: count(item.received),
          previewDataUri: safePreviewDataUri(item.preview_data_uri)
        }
      }),
      topFriends: list(emojis.top_friends, 12).map(raw => {
        const item = object(raw)
        return { ...friend(item), total: count(item.total), sent: count(item.sent), received: count(item.received) }
      })
    },
    voices: {
      total: count(voices.total),
      sent: count(voices.sent),
      received: count(voices.received),
      totalDurationMs: count(voices.total_duration_ms),
      sentDurationMs: count(voices.sent_duration_ms),
      receivedDurationMs: count(voices.received_duration_ms),
      longVoiceCount: count(voices.long_voice_count),
      longestVoice: nullable(voices.longest_voice, raw => {
        const item = object(raw)
        return { ...friend(item), durationMs: positive(item.duration_ms), direction: count(item.direction), date: date(item.date) }
      }),
      topFriends: list(voices.top_friends, 12).map(raw => {
        const item = object(raw)
        return { ...friend(item), count: positive(item.count), durationMs: count(item.duration_ms) }
      })
    },
    calls: {
      total: count(calls.total),
      sent: count(calls.sent),
      received: count(calls.received),
      nightCalls: count(calls.night_calls),
      topFriends: list(calls.top_friends, 12).map(raw => {
        const item = object(raw)
        return { ...friend(item), count: positive(item.count) }
      })
    },
    visuals: {
      imagesSent: count(visuals.images_sent),
      imagesReceived: count(visuals.images_received),
      videosSent: count(visuals.videos_sent),
      videosReceived: count(visuals.videos_received),
      topFriends: list(visuals.top_friends, 12).map(raw => {
        const item = object(raw)
        return { ...friend(item), images: count(item.images), videos: count(item.videos) }
      })
    },
    monthly
  }
}

/* -------------------------------------------------------------------------- */
/* 5. 年度人情账单·红包与转账报告                                              */
/* -------------------------------------------------------------------------- */

export function ledgerReportFromWire(report: Record<string, unknown>): WeFlowLiteLedgerReport {
  if (report.algorithm_version !== LEDGER_ALGORITHM_VERSION) invalid()
  const period = reportPeriod(report)
  const overview = object(report.overview)
  const highlights = object(report.highlights)
  const monthly = list(report.monthly, MAX_MONTHS).map(raw => {
    const item = object(raw)
    return {
      month: month(item.month),
      transferSentCents: count(item.transfer_sent_cents),
      transferReceivedCents: count(item.transfer_received_cents),
      redPacketCount: count(item.red_packet_count)
    }
  })
  monthSeries(monthly.map(item => item.month), period.year)
  return {
    algorithmVersion: LEDGER_ALGORITHM_VERSION,
    ...period,
    overview: {
      conversationsAnalyzed: count(overview.conversations_analyzed),
      conversationsFailed: count(overview.conversations_failed),
      conversationsExcluded: count(overview.conversations_excluded),
      truncated: boolean(overview.truncated),
      transferSentCount: count(overview.transfer_sent_count),
      transferReceivedCount: count(overview.transfer_received_count),
      transferSentCents: count(overview.transfer_sent_cents),
      transferReceivedCents: count(overview.transfer_received_cents),
      redPacketSentCount: count(overview.red_packet_sent_count),
      redPacketReceivedCount: count(overview.red_packet_received_count),
      redPacketGroupCount: count(overview.red_packet_group_count)
    },
    highlights: {
      maxTransfer: nullable(highlights.max_transfer, raw => {
        const item = object(raw)
        return { ...friend(item), amountCents: positive(item.amount_cents), direction: count(item.direction), date: date(item.date) }
      }),
      specialAmounts: list(highlights.special_amounts, 20).map(raw => {
        const item = object(raw)
        return { label: text(item.label, 40), amountCents: positive(item.amount_cents), count: positive(item.count) }
      })
    },
    topPartners: list(report.top_partners, 16).map(raw => {
      const item = object(raw)
      return {
        ...friend(item),
        transferSentCents: count(item.transfer_sent_cents),
        transferReceivedCents: count(item.transfer_received_cents),
        transferCount: count(item.transfer_count),
        redPacketSent: count(item.red_packet_sent),
        redPacketReceived: count(item.red_packet_received)
      }
    }),
    topRedPacketGroups: list(report.top_red_packet_groups, 12).map(raw => {
      const item = object(raw)
      return { ...friend(item), count: positive(item.count), sent: count(item.sent) }
    }),
    topBlessings: phrases(report.top_blessings, 16),
    monthly,
    peakDays: list(report.peak_days, 10).map(raw => {
      const item = object(raw)
      return { date: date(item.date), totalCount: positive(item.total_count), transferCents: count(item.transfer_cents) }
    })
  }
}

/* -------------------------------------------------------------------------- */
/* 6. 年度工作与生活边界报告                                                    */
/* -------------------------------------------------------------------------- */

export function workLifeReportFromWire(report: Record<string, unknown>): WeFlowLiteWorkLifeReport {
  if (report.algorithm_version !== WORKLIFE_ALGORITHM_VERSION) invalid()
  const period = reportPeriod(report)
  const overview = object(report.overview)
  const files = object(report.files)
  const battery = object(report.social_battery)
  const monthly = list(battery.monthly, MAX_MONTHS).map(raw => {
    const item = object(raw)
    return {
      month: month(item.month),
      messages: count(item.messages),
      replyRate: nullableRatio(item.reply_rate),
      avgReplyMs: nullableReplyMs(item.avg_reply_ms),
      workHoursShare: ratio(item.work_hours_share)
    }
  })
  monthSeries(monthly.map(item => item.month), period.year)
  const batteryPeak = (raw: unknown) => {
    const item = object(raw)
    return { month: month(item.month), replyRate: nullableRatio(item.reply_rate), avgReplyMs: nullableReplyMs(item.avg_reply_ms) }
  }
  return {
    algorithmVersion: WORKLIFE_ALGORITHM_VERSION,
    ...period,
    overview: {
      conversationsAnalyzed: count(overview.conversations_analyzed),
      conversationsFailed: count(overview.conversations_failed),
      conversationsExcluded: count(overview.conversations_excluded),
      truncated: boolean(overview.truncated),
      totalMessages: count(overview.total_messages),
      workHoursMessages: count(overview.work_hours_messages),
      afterHoursMessages: count(overview.after_hours_messages),
      weekendMessages: count(overview.weekend_messages),
      lateNightMessages: count(overview.late_night_messages),
      enterpriseFriends: count(overview.enterprise_friends),
      enterpriseGroups: count(overview.enterprise_groups),
      enterpriseMessages: count(overview.enterprise_messages),
      groupMentionsTotal: count(overview.group_mentions_total),
      groupMentionsAfterHours: count(overview.group_mentions_after_hours)
    },
    workChats: list(report.work_chats, 16).map(workLifeChatRow),
    afterHoursDisturbers: list(report.after_hours_disturbers, 16).map(workLifeChatRow),
    files: {
      totalFiles: count(files.total_files),
      sentFiles: count(files.sent_files),
      receivedFiles: count(files.received_files),
      totalBytes: count(files.total_bytes),
      byExtension: list(files.by_extension, 12).map(raw => {
        const item = object(raw)
        return { ext: text(item.ext, 32), count: positive(item.count), bytes: count(item.bytes) }
      }),
      topPartners: list(files.top_partners, 12).map(raw => {
        const item = object(raw)
        return { ...friend(item), count: positive(item.count), bytes: count(item.bytes) }
      })
    },
    socialBattery: {
      inboundSessions: count(battery.inbound_sessions),
      repliedSessions: count(battery.replied_sessions),
      unrepliedSessions: count(battery.unreplied_sessions),
      replyRate: nullableRatio(battery.reply_rate),
      fastReplyRate: nullableRatio(battery.fast_reply_rate),
      avgReplyMs: nullableReplyMs(battery.avg_reply_ms),
      monthly,
      lowestBatteryMonth: nullable(battery.lowest_battery_month, batteryPeak),
      peakBatteryMonth: nullable(battery.peak_battery_month, batteryPeak)
    },
    heatmap: heatmap(report.heatmap)
  }
}

/* -------------------------------------------------------------------------- */
/* 7. 跨年编年史                                                               */
/* -------------------------------------------------------------------------- */

export function chronicleReportFromWire(report: Record<string, unknown>): WeFlowLiteChronicleReport {
  if (report.algorithm_version !== CHRONICLE_ALGORITHM_VERSION) invalid()
  const period = reportPeriod(report)
  const overview = object(report.overview)
  return {
    algorithmVersion: CHRONICLE_ALGORITHM_VERSION,
    ...period,
    overview: {
      conversationsAnalyzed: count(overview.conversations_analyzed),
      conversationsFailed: count(overview.conversations_failed),
      conversationsExcluded: count(overview.conversations_excluded),
      truncated: boolean(overview.truncated),
      earliestYear: nullable(overview.earliest_year, yearNum),
      latestYear: nullable(overview.latest_year, yearNum),
      activeYears: count(overview.active_years),
      totalMessages: count(overview.total_messages),
      totalFriends: count(overview.total_friends),
      totalActiveDays: count(overview.total_active_days),
      peakYear: nullable(overview.peak_year, raw => {
        const item = object(raw)
        return { year: yearNum(item.year), messages: positive(item.messages) }
      })
    },
    years: list(report.years, 200).map(raw => {
      const item = object(raw)
      return {
        year: yearNum(item.year),
        totalMessages: count(item.total_messages),
        sent: count(item.sent),
        received: count(item.received),
        activeDays: count(item.active_days),
        friends: count(item.friends),
        nightShare: ratio(item.night_share),
        avgReplyMs: nullableReplyMs(item.avg_reply_ms),
        peakHour: nullableHour(item.peak_hour),
        topFriend: nullable(item.top_friend, rawF => {
          const fi = object(rawF)
          return { ...friend(fi), messages: positive(fi.messages), share: ratio(fi.share) }
        }),
        busiestMonth: nullable(item.busiest_month, rawM => {
          const mi = object(rawM)
          return { month: month(mi.month), messages: positive(mi.messages) }
        })
      }
    }),
    evergreenFriends: list(report.evergreen_friends, 16).map(raw => {
      const item = object(raw)
      return {
        ...friend(item),
        yearsActive: positive(item.years_active),
        firstYear: yearNum(item.first_year),
        lastYear: yearNum(item.last_year),
        totalMessages: positive(item.total_messages)
      }
    }),
    risingFriends: list(report.rising_friends, 12).map(raw => {
      const item = object(raw)
      return {
        ...friend(item),
        latestYearMessages: positive(item.latest_year_messages),
        previousYearMessages: count(item.previous_year_messages)
      }
    }),
    rhythmShift: nullable(report.rhythm_shift, raw => {
      const item = object(raw)
      return {
        earliestYear: yearNum(item.earliest_year),
        latestYear: yearNum(item.latest_year),
        earliestNightShare: ratio(item.earliest_night_share),
        latestNightShare: ratio(item.latest_night_share),
        earliestPeakHour: nullableHour(item.earliest_peak_hour),
        latestPeakHour: nullableHour(item.latest_peak_hour),
        earliestDailyAvg: nonNegNumber(item.earliest_daily_avg),
        latestDailyAvg: nonNegNumber(item.latest_daily_avg)
      }
    })
  }
}

/* -------------------------------------------------------------------------- */
/* 8. 年度分享与兴趣足迹报告                                                    */
/* -------------------------------------------------------------------------- */

export function sharesReportFromWire(report: Record<string, unknown>): WeFlowLiteSharesReport {
  if (report.algorithm_version !== SHARES_ALGORITHM_VERSION) invalid()
  const period = reportPeriod(report)
  const overview = object(report.overview)
  const links = object(report.links)
  const mini = object(report.mini_programs)
  const locations = object(report.locations)
  const pats = object(report.pats)
  const monthly = list(report.monthly, MAX_MONTHS).map(raw => {
    const item = object(raw)
    return {
      month: month(item.month),
      links: count(item.links),
      miniPrograms: count(item.mini_programs),
      locations: count(item.locations),
      pats: count(item.pats)
    }
  })
  monthSeries(monthly.map(item => item.month), period.year)
  return {
    algorithmVersion: SHARES_ALGORITHM_VERSION,
    ...period,
    overview: {
      conversationsAnalyzed: count(overview.conversations_analyzed),
      conversationsFailed: count(overview.conversations_failed),
      conversationsExcluded: count(overview.conversations_excluded),
      truncated: boolean(overview.truncated),
      totalShares: count(overview.total_shares),
      linksCount: count(overview.links_count),
      miniProgramsCount: count(overview.mini_programs_count),
      locationsCount: count(overview.locations_count),
      patsCount: count(overview.pats_count)
    },
    links: {
      sent: count(links.sent),
      received: count(links.received),
      topPlatforms: list(links.top_platforms, 20).map(raw => {
        const item = object(raw)
        return {
          platform: text(item.platform, 80),
          domain: text(item.domain, 120),
          count: positive(item.count),
          sent: count(item.sent),
          received: count(item.received)
        }
      }),
      topFriends: list(links.top_friends, 12).map(raw => {
        const item = object(raw)
        return { ...friend(item), count: positive(item.count), sent: count(item.sent), received: count(item.received) }
      })
    },
    miniPrograms: {
      sent: count(mini.sent),
      received: count(mini.received),
      topApps: list(mini.top_apps, 16).map(raw => {
        const item = object(raw)
        return { name: codePoints(item.name, 120, 1), count: positive(item.count), sent: count(item.sent), received: count(item.received) }
      })
    },
    locations: {
      sent: count(locations.sent),
      received: count(locations.received),
      distinctPlaces: count(locations.distinct_places),
      topPlaces: list(locations.top_places, 20).map(raw => {
        const item = object(raw)
        return { label: codePoints(item.label, 160, 1), count: positive(item.count), lastDate: date(item.last_date) }
      }),
      topFriends: list(locations.top_friends, 10).map(raw => {
        const item = object(raw)
        return { ...friend(item), count: positive(item.count) }
      })
    },
    pats: {
      total: count(pats.total),
      sent: count(pats.sent),
      received: count(pats.received),
      groupPats: count(pats.group_pats),
      topPartners: list(pats.top_partners, 12).map(raw => {
        const item = object(raw)
        return { ...friend(item), count: positive(item.count) }
      })
    },
    monthly
  }
}

/* -------------------------------------------------------------------------- */
/* 9. 多人关系对比报告·小圈子                                                   */
/* -------------------------------------------------------------------------- */

export function circleReportFromWire(report: Record<string, unknown>): WeFlowLiteCircleReport {
  if (report.algorithm_version !== CIRCLE_ALGORITHM_VERSION) invalid()
  const period = reportPeriod(report)
  const overview = object(report.overview)
  const awards = object(report.awards)
  const members = list(report.members, MAX_CIRCLE_CONVERSATIONS).map(raw => {
    const item = object(raw)
    return {
      ...friend(item),
      totalMessages: count(item.total_messages),
      sent: count(item.sent),
      received: count(item.received),
      wordsMine: count(item.words_mine),
      wordsPeer: count(item.words_peer),
      activeDays: count(item.active_days),
      nightMessages: count(item.night_messages),
      nightShare: ratio(item.night_share),
      startsMine: count(item.starts_mine),
      startsPeer: count(item.starts_peer),
      rateMine: nullableRatio(item.rate_mine),
      myReplyAvgMs: nullableReplyMs(item.my_reply_avg_ms),
      peerReplyAvgMs: nullableReplyMs(item.peer_reply_avg_ms),
      longestStreakDays: count(item.longest_streak_days),
      firstEverUnixMs: nullableMs(item.first_ever_unix_ms),
      peakHour: nullableHour(item.peak_hour),
      emojiCount: count(item.emoji_count),
      voiceCount: count(item.voice_count),
      imageCount: count(item.image_count)
    }
  })
  if (members.length < MIN_CIRCLE_CONVERSATIONS) invalid()
  const monthly = list(report.monthly, MAX_MONTHS).map(raw => {
    const item = object(raw)
    return {
      month: month(item.month),
      counts: list(item.counts, members.length, true).map(count)
    }
  })
  monthSeries(monthly.map(item => item.month), period.year)
  return {
    algorithmVersion: CIRCLE_ALGORITHM_VERSION,
    ...period,
    overview: {
      memberCount: count(overview.member_count),
      totalMessages: count(overview.total_messages),
      sentMessages: count(overview.sent_messages),
      receivedMessages: count(overview.received_messages),
      activeDays: count(overview.active_days),
      conversationsFailed: count(overview.conversations_failed),
      truncated: boolean(overview.truncated)
    },
    members,
    awards: {
      mostMessages: awardWinner(awards.most_messages),
      fastestMyReply: awardWinner(awards.fastest_my_reply),
      fastestPeerReply: awardWinner(awards.fastest_peer_reply),
      mostNight: awardWinner(awards.most_night),
      longestStreak: awardWinner(awards.longest_streak),
      mostBalanced: awardWinner(awards.most_balanced),
      earliestKnown: awardWinner(awards.earliest_known)
    },
    monthly,
    sharedPhrases: list(report.shared_phrases, 20).map(raw => {
      const item = object(raw)
      return {
        text: codePoints(item.text, 200, 1),
        total: positive(item.total),
        memberCount: positive(item.member_count)
      }
    })
  }
}

export { nullableText }
