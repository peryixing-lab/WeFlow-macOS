import type { AggregateCategoryId, ReportFriend, ReportHeatmap } from './aggregate-analysis.ts'
import type { AggregateReadFailure } from './aggregate-read-failures.ts'

/** The 9 extended annual report scopes added alongside 'annual' and 'dual'. */
export type ExtraAnnualReportScope =
  | 'group_annual'
  | 'groups_annual'
  | 'moments'
  | 'media'
  | 'ledger'
  | 'worklife'
  | 'chronicle'
  | 'shares'
  | 'circle'

export type AnnualReportKind = 'annual' | 'dual' | ExtraAnnualReportScope

export type ReportPeriodFields = {
  readFailureReasons?: readonly AggregateReadFailure[]
  utcOffsetMinutes: number
  fromUnixMs: number | null
  toUnixMs: number | null
  year: number | null
  allTime: boolean
}

export type ReportDateRun = { days: number; startDate: string; endDate: string }
export type ReportPhrase = { text: string; count: number }

/* -------------------------------------------------------------------------- */
/* 1. 单群年度报告 (alpha-group-annual-v1)                                     */
/* -------------------------------------------------------------------------- */

export type GroupSenderRow = {
  senderId: string
  displayName?: string
  messages: number
  isSelf: boolean
  share: number
  activeDays: number
  nightMessages: number
  emojiCount: number
  imageCount: number
  redPacketCount: number
}

export type WeFlowLiteGroupAnnualReport = ReportPeriodFields & {
  algorithmVersion: 'alpha-group-annual-v1'
  conversationId: string
  displayName: string
  conversationsFailed: number
  truncated: boolean
  overview: {
    totalMessages: number
    myMessages: number
    myShare: number
    myRank: number | null
    activeDays: number
    distinctSenders: number
    firstMessageUnixMs: number | null
    lastMessageUnixMs: number | null
    categories: Array<{ category: AggregateCategoryId; messages: number }>
  }
  topSenders: GroupSenderRow[]
  heatmap: ReportHeatmap
  monthly: Array<{ month: string; total: number; mine: number }>
  busiestDay: { date: string; messages: number; topSenderId: string | null; topSenderMessages: number } | null
  streak: ReportDateRun | null
  personas: {
    nightOwl: { senderId: string; displayName?: string; messages: number; totalNightMessages: number } | null
    topicStarter: { senderId: string; displayName?: string; starts: number; totalBursts: number } | null
    emojiKing: { senderId: string; displayName?: string; count: number } | null
    redPacketKing: { senderId: string; displayName?: string; count: number } | null
  }
  repeater: {
    text: string
    maxChain: number
    totalRepeats: number
    topRepeaterId: string | null
    topRepeaterCount: number
  } | null
  mentions: {
    mentionsToMe: number
    mentionsAll: number
    topMentionerId: string | null
    topMentionerCount: number
  }
  phrases: ReportPhrase[]
  myPhrases: ReportPhrase[]
}

/* -------------------------------------------------------------------------- */
/* 2. 全群聊年度报告 (alpha-groups-annual-v1)                                   */
/* -------------------------------------------------------------------------- */

export type GroupsAnnualGroupRow = ReportFriend & {
  messages: number
  mine: number
  activeDays: number
  distinctSenders: number
  myRank: number | null
  workdayShare: number
}

export type WeFlowLiteGroupsAnnualReport = ReportPeriodFields & {
  algorithmVersion: 'alpha-groups-annual-v1'
  overview: {
    groupsAnalyzed: number
    activeGroups: number
    conversationsFailed: number
    truncated: boolean
    totalMessages: number
    myMessages: number
    myShare: number
    activeDays: number
    firstMessageUnixMs: number | null
    lastMessageUnixMs: number | null
    categories: Array<{ category: AggregateCategoryId; messages: number }>
  }
  topGroups: GroupsAnnualGroupRow[]
  mostSpokenGroups: GroupsAnnualGroupRow[]
  lurkerGroups: GroupsAnnualGroupRow[]
  mentions: {
    mentionTotal: number
    mentionAllTotal: number
    topGroups: Array<ReportFriend & { mentions: number; mentionsAll: number }>
    topSenders: Array<{ senderId: string; count: number }>
  }
  rhythm: {
    heatmap: ReportHeatmap
    monthly: Array<{ month: string; total: number; mine: number }>
    workdayMessages: number
    offhoursMessages: number
    busiestDay: { date: string; messages: number; topGroup: (ReportFriend & { messages: number }) | null } | null
  }
  myPhrases: ReportPhrase[]
}

/* -------------------------------------------------------------------------- */
/* 3. 朋友圈年度报告 (alpha-moments-v1)                                        */
/* -------------------------------------------------------------------------- */

export type MomentHighlight = {
  date: string
  contentType: number
  snippet: string
  location: string
}

export type WeFlowLiteMomentsReport = ReportPeriodFields & {
  algorithmVersion: 'alpha-moments-v1'
  status: 'ok' | 'unavailable'
  overview: {
    totalPosts: number
    activeDays: number
    firstPostUnixMs: number | null
    lastPostUnixMs: number | null
    nightPosts: number
    withLocationPosts: number
    totalChars: number
    avgChars: number
    longestGap: ReportDateRun | null
  }
  postTypes: Array<{ contentType: number; count: number }>
  heatmap: ReportHeatmap
  monthly: Array<{ month: string; posts: number }>
  busiestMonth: { month: string; posts: number } | null
  locations: Array<{ label: string; count: number }>
  phrases: ReportPhrase[]
  interactions: {
    available: boolean
    likesReceived: number
    commentsReceived: number
    likesGiven: number
    commentsGiven: number
    topLikers: Array<{ username: string; count: number }>
    topCommenters: Array<{ username: string; count: number }>
    topLikedAuthors: Array<{ username: string; count: number }>
  }
  highlights: {
    firstPost: MomentHighlight | null
    longestPost: MomentHighlight | null
  }
}

/* -------------------------------------------------------------------------- */
/* 4. 年度表情包与多媒体报告 (alpha-media-v1)                                   */
/* -------------------------------------------------------------------------- */

export type WeFlowLiteMediaReport = ReportPeriodFields & {
  algorithmVersion: 'alpha-media-v1'
  overview: {
    conversationsAnalyzed: number
    conversationsFailed: number
    conversationsExcluded: number
    truncated: boolean
    totalMedia: number
    images: number
    voices: number
    videos: number
    emojis: number
    calls: number
    totalBytes: number
  }
  emojis: {
    total: number
    sent: number
    received: number
    distinctCount: number
    topEmojis: Array<{ md5: string; count: number; sent: number; received: number; previewDataUri: string | null }>
    topFriends: Array<ReportFriend & { total: number; sent: number; received: number }>
  }
  voices: {
    total: number
    sent: number
    received: number
    totalDurationMs: number
    sentDurationMs: number
    receivedDurationMs: number
    longVoiceCount: number
    longestVoice: (ReportFriend & { durationMs: number; direction: number; date: string }) | null
    topFriends: Array<ReportFriend & { count: number; durationMs: number }>
  }
  calls: {
    total: number
    sent: number
    received: number
    nightCalls: number
    topFriends: Array<ReportFriend & { count: number }>
  }
  visuals: {
    imagesSent: number
    imagesReceived: number
    videosSent: number
    videosReceived: number
    topFriends: Array<ReportFriend & { images: number; videos: number }>
  }
  monthly: Array<{ month: string; images: number; voices: number; videos: number; emojis: number; calls: number }>
}

/* -------------------------------------------------------------------------- */
/* 5. 年度人情账单·红包与转账报告 (alpha-ledger-v1)                             */
/* -------------------------------------------------------------------------- */

export type WeFlowLiteLedgerReport = ReportPeriodFields & {
  algorithmVersion: 'alpha-ledger-v1'
  overview: {
    conversationsAnalyzed: number
    conversationsFailed: number
    conversationsExcluded: number
    truncated: boolean
    transferSentCount: number
    transferReceivedCount: number
    transferSentCents: number
    transferReceivedCents: number
    redPacketSentCount: number
    redPacketReceivedCount: number
    redPacketGroupCount: number
  }
  highlights: {
    maxTransfer: (ReportFriend & { amountCents: number; direction: number; date: string }) | null
    specialAmounts: Array<{ label: string; amountCents: number; count: number }>
  }
  topPartners: Array<ReportFriend & {
    transferSentCents: number
    transferReceivedCents: number
    transferCount: number
    redPacketSent: number
    redPacketReceived: number
  }>
  topRedPacketGroups: Array<ReportFriend & { count: number; sent: number }>
  topBlessings: ReportPhrase[]
  monthly: Array<{ month: string; transferSentCents: number; transferReceivedCents: number; redPacketCount: number }>
  peakDays: Array<{ date: string; totalCount: number; transferCents: number }>
}

/* -------------------------------------------------------------------------- */
/* 6. 年度工作与生活边界报告 (alpha-worklife-v1)                                */
/* -------------------------------------------------------------------------- */

export type WorkLifeChatRow = ReportFriend & {
  isGroup: boolean
  isEnterprise: boolean
  totalMessages: number
  workHoursShare: number
  afterHoursMessages: number
}

export type WorkLifeBatteryMonth = {
  month: string
  messages: number
  replyRate: number | null
  avgReplyMs: number | null
  workHoursShare: number
}

export type WeFlowLiteWorkLifeReport = ReportPeriodFields & {
  algorithmVersion: 'alpha-worklife-v1'
  overview: {
    conversationsAnalyzed: number
    conversationsFailed: number
    conversationsExcluded: number
    truncated: boolean
    totalMessages: number
    workHoursMessages: number
    afterHoursMessages: number
    weekendMessages: number
    lateNightMessages: number
    enterpriseFriends: number
    enterpriseGroups: number
    enterpriseMessages: number
    groupMentionsTotal: number
    groupMentionsAfterHours: number
  }
  workChats: WorkLifeChatRow[]
  afterHoursDisturbers: WorkLifeChatRow[]
  files: {
    totalFiles: number
    sentFiles: number
    receivedFiles: number
    totalBytes: number
    byExtension: Array<{ ext: string; count: number; bytes: number }>
    topPartners: Array<ReportFriend & { count: number; bytes: number }>
  }
  socialBattery: {
    inboundSessions: number
    repliedSessions: number
    unrepliedSessions: number
    replyRate: number | null
    fastReplyRate: number | null
    avgReplyMs: number | null
    monthly: WorkLifeBatteryMonth[]
    lowestBatteryMonth: { month: string; replyRate: number | null; avgReplyMs: number | null } | null
    peakBatteryMonth: { month: string; replyRate: number | null; avgReplyMs: number | null } | null
  }
  heatmap: ReportHeatmap
}

/* -------------------------------------------------------------------------- */
/* 7. 跨年编年史·多年度变迁报告 (alpha-chronicle-v1)                            */
/* -------------------------------------------------------------------------- */

export type ChronicleYearRow = {
  year: number
  totalMessages: number
  sent: number
  received: number
  activeDays: number
  friends: number
  nightShare: number
  avgReplyMs: number | null
  peakHour: number | null
  topFriend: (ReportFriend & { messages: number; share: number }) | null
  busiestMonth: { month: string; messages: number } | null
}

export type WeFlowLiteChronicleReport = ReportPeriodFields & {
  algorithmVersion: 'alpha-chronicle-v1'
  overview: {
    conversationsAnalyzed: number
    conversationsFailed: number
    conversationsExcluded: number
    truncated: boolean
    earliestYear: number | null
    latestYear: number | null
    activeYears: number
    totalMessages: number
    totalFriends: number
    totalActiveDays: number
    peakYear: { year: number; messages: number } | null
  }
  years: ChronicleYearRow[]
  evergreenFriends: Array<ReportFriend & { yearsActive: number; firstYear: number; lastYear: number; totalMessages: number }>
  risingFriends: Array<ReportFriend & { latestYearMessages: number; previousYearMessages: number }>
  rhythmShift: {
    earliestYear: number
    latestYear: number
    earliestNightShare: number
    latestNightShare: number
    earliestPeakHour: number | null
    latestPeakHour: number | null
    earliestDailyAvg: number
    latestDailyAvg: number
  } | null
}

/* -------------------------------------------------------------------------- */
/* 8. 年度分享与兴趣足迹报告 (alpha-shares-v1)                                  */
/* -------------------------------------------------------------------------- */

export type WeFlowLiteSharesReport = ReportPeriodFields & {
  algorithmVersion: 'alpha-shares-v1'
  overview: {
    conversationsAnalyzed: number
    conversationsFailed: number
    conversationsExcluded: number
    truncated: boolean
    totalShares: number
    linksCount: number
    miniProgramsCount: number
    locationsCount: number
    patsCount: number
  }
  links: {
    sent: number
    received: number
    topPlatforms: Array<{ platform: string; domain: string; count: number; sent: number; received: number }>
    topFriends: Array<ReportFriend & { count: number; sent: number; received: number }>
  }
  miniPrograms: {
    sent: number
    received: number
    topApps: Array<{ name: string; count: number; sent: number; received: number }>
  }
  locations: {
    sent: number
    received: number
    distinctPlaces: number
    topPlaces: Array<{ label: string; count: number; lastDate: string }>
    topFriends: Array<ReportFriend & { count: number }>
  }
  pats: {
    total: number
    sent: number
    received: number
    groupPats: number
    topPartners: Array<ReportFriend & { count: number }>
  }
  monthly: Array<{ month: string; links: number; miniPrograms: number; locations: number; pats: number }>
}

/* -------------------------------------------------------------------------- */
/* 9. 多人关系对比报告·小圈子 (alpha-circle-v1)                                 */
/* -------------------------------------------------------------------------- */

export type CircleMemberRow = ReportFriend & {
  totalMessages: number
  sent: number
  received: number
  wordsMine: number
  wordsPeer: number
  activeDays: number
  nightMessages: number
  nightShare: number
  startsMine: number
  startsPeer: number
  rateMine: number | null
  myReplyAvgMs: number | null
  peerReplyAvgMs: number | null
  longestStreakDays: number
  firstEverUnixMs: number | null
  peakHour: number | null
  emojiCount: number
  voiceCount: number
  imageCount: number
}

export type CircleAwardWinner = (ReportFriend & { valueNumber: number }) | null

export type WeFlowLiteCircleReport = ReportPeriodFields & {
  algorithmVersion: 'alpha-circle-v1'
  overview: {
    memberCount: number
    totalMessages: number
    sentMessages: number
    receivedMessages: number
    activeDays: number
    conversationsFailed: number
    truncated: boolean
  }
  members: CircleMemberRow[]
  awards: {
    mostMessages: CircleAwardWinner
    fastestMyReply: CircleAwardWinner
    fastestPeerReply: CircleAwardWinner
    mostNight: CircleAwardWinner
    longestStreak: CircleAwardWinner
    mostBalanced: CircleAwardWinner
    earliestKnown: CircleAwardWinner
  }
  monthly: Array<{ month: string; counts: number[] }>
  sharedPhrases: Array<{ text: string; total: number; memberCount: number }>
}
